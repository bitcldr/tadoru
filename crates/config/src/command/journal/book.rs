//! The book of the zones: the state of the journals of the zones that a writer changes with the
//! gate of the applier held.

use std::sync::{Arc, Mutex};

use crate::command::copies::HeldCopy;
use crate::command::copies::root::RootBook;
use crate::command::view;

pub(in crate::command) mod times;

mod start_stops;

#[cfg(test)]
mod for_tests;

/// The state of the journals of the zones behind the gate of the applier, which only a turn of the
/// held gate reaches. The heads, the zones at their files, the results owed, the freeze of each
/// zone, the published view, the logs of the watcher, the checkpoints and the prunes stay on the
/// manager: a reader or a writer reaches each of them with no gate.
#[derive(Default)]
pub(in crate::command) struct ZoneBook {
    /// The zones that the replay of the start stopped, with the reason, which every generation of
    /// this process keeps stopped (`command/journal/updates.rs`).
    stopped: Mutex<std::collections::HashMap<zone::ZoneId, Arc<str>>>,
    /// The zones of [`ZoneBook::stopped`] that this process stopped because their journal
    /// differs from what it wrote, with the reason. Each generation that changes and
    /// marks one is refused with that reason, and each goes with its stop.
    differing: Mutex<std::collections::HashMap<zone::ZoneId, Arc<str>>>,
    /// The zones that the recovery of the start stopped, and whether it stopped every zone, which
    /// the replay of the start and every generation keep (`book/start_stops.rs`).
    start_stops: Mutex<start_stops::StartStops>,
    /// The view that a writer under the lock built last, published or not, so the next build of
    /// the same state takes it up rather than build it again (`command/view.rs`).
    view_prepared: arc_swap::ArcSwapOption<view::ZoneView>,
    /// The store of the times of the records, what this process knows of each zone, and the queue
    /// of the lock that runs (`journal/book/times.rs`, which holds the methods that reach it).
    /// Counted, so each change builds a new view.
    times: view::Counted<times::TimesState>,
    /// Why the last append of a thaw failed, by its zone, for the answer of the thaw that made it
    /// (`command/zone_files/thaw.rs`). The hold of the thaw comes from the journal, not from this.
    thaw_problem: Mutex<Option<(zone::ZoneId, String)>>,
    /// The last copy that each secondary zone loaded, with the deadline that it serves to, by its
    /// zone, beside the zone of the set (`command/copies.rs`). The set holds the zone of the copy
    /// where it serves, and the zone stopped where it expired, so an incremental transfer and a
    /// check read the copy here.
    copies: Mutex<std::collections::HashMap<zone::ZoneId, HeldCopy>>,
    /// The copy of the root that the local root holds, its generation and the last note of a
    /// revision (`command/copies/root.rs`). The copy is in no set of zones.
    root: Mutex<RootBook>,
    /// The generation of each secondary zone of the revisions in force, by its zone, with its
    /// apex: the revision since which the zone has been a secondary at that apex
    /// (`command/copies/asked.rs`). A zone that leaves and comes back, or comes back at another
    /// apex, takes the revision in which it comes back, so a try that started for the zone before
    /// is refused. Only the revision in force writes it: the first read after a start seeds it from
    /// that revision, where no revision was published since the start, and each revision that is
    /// published then notes its own. So the generation of each secondary at a start is the
    /// revision in force, because no try of a past process survives a start. A read writes no
    /// generation of the snapshot that it is given.
    generations: Mutex<Generations>,
}

/// The generations of the secondary zones, and whether a revision wrote them since the start.
#[derive(Default)]
struct Generations {
    written: bool,
    held: std::collections::HashMap<zone::ZoneId, (dns_proto::Name<'static>, u64)>,
    /// The TSIG key of the primaries of each secondary zone of the last revision noted, and
    /// whether the zone was on.
    keys: std::collections::HashMap<zone::ZoneId, (Option<dns_proto::Name<'static>>, bool)>,
    /// The key turn of each secondary zone: the revision that last changed its key, or turned it
    /// off or on while a key stood before or after, and 0 where no noted revision did. A try
    /// takes the turn when it starts, and the lock refuses its load and its check where the turn
    /// moved since. So a try never crosses a change of the key, also one that goes from a key to
    /// another and back, which leaves the name the same.
    turns: std::collections::HashMap<zone::ZoneId, u64>,
    /// The encrypted primaries of each secondary zone of the last revision noted, `None` for plain
    /// ones.
    channels: std::collections::HashMap<zone::ZoneId, Option<settings::zones::EncryptedPrimaries>>,
    /// The channel turn of each secondary zone: a value that moves at each revision that changes
    /// how the zone asks its primaries, plain or encrypted with other entries, pins or client
    /// certificate, and 0 where no noted revision did. A try takes the turn and its cell when it
    /// starts. The gate of each of its sends compares the cell with the turn, and the lock refuses
    /// its load and its check where the turn moved, also over a switch and a switch back. Each move
    /// takes a value that no turn held before ([`Generations::fresh_turn`]), and the cell of a zone
    /// that leaves moves before it goes, so a try that holds it never matches again.
    channel_turns: std::collections::HashMap<zone::ZoneId, ChannelTurn>,
    /// The last value that a channel turn took.
    last_turn: u64,
    /// The zones whose turn a publish moved before its activation, until the note after it. A
    /// publish that unwinds inside its activation leaves them here: the query path may serve the
    /// new revision while `Live` still holds the one before, so each try of them gets a turn that
    /// no cell holds until a later note says which revision serves.
    unsettled: std::collections::HashSet<zone::ZoneId>,
}

/// The channel turn of one secondary zone, shared with each try that read it: the note of a
/// revision stores the new turn, and a try reads it with no lock of the applier.
#[derive(Debug, Clone, Default)]
pub struct ChannelTurn(Arc<std::sync::atomic::AtomicU64>);

impl ChannelTurn {
    /// The turn in force now.
    pub fn now(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn set(&self, turn: u64) {
        self.0.store(turn, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The turn of a try whose channel is not the one noted for its zone, or whose zone is unsettled:
/// no cell ever holds it, so each send of the try fails its gate.
const REVOKED: u64 = u64::MAX;

impl Generations {
    /// Note the generation of each secondary zone of `snapshot`: a zone held at the same apex keeps
    /// its generation, a new one, or one at another apex, takes the revision of `snapshot`, and a
    /// zone that `snapshot` holds as no secondary goes.
    fn note(&mut self, snapshot: &settings::live::Snapshot) {
        self.written = true;
        self.note_keys(snapshot);
        self.note_channels(snapshot);
        self.held.retain(|id, _| snapshot.secondaries.contains(id));
        for id in snapshot.secondaries.iter() {
            let Some(apex) = apex_in(snapshot, id) else {
                self.held.remove(id);
                continue;
            };
            let same = self
                .held
                .get(id)
                .is_some_and(|(held, _)| held.wire().eq_ignore_ascii_case(apex.wire()));
            if !same {
                self.held
                    .insert(id.clone(), (apex.clone(), snapshot.revision.value()));
            }
        }
    }
}

impl Generations {
    /// Note the key of the primaries of each secondary zone of `snapshot`, and move the key turn
    /// ([`Generations::turns`]) of each zone whose key, or whose state on or off with a key, the
    /// revision changes. Each revision is noted as it is published, so a change that the refresh
    /// task never reads, such as a key changed and changed back, moves the turn all the same. A
    /// zone noted for the first time keeps the turn 0.
    fn note_keys(&mut self, snapshot: &settings::live::Snapshot) {
        self.keys.retain(|id, _| snapshot.secondaries.contains(id));
        self.turns.retain(|id, _| snapshot.secondaries.contains(id));
        for id in snapshot.secondaries.iter() {
            let zone = snapshot
                .zones
                .iter()
                .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id);
            let key = zone
                .and_then(|zone| zone.overrides().notifiers())
                .and_then(zone::Notifiers::key)
                .cloned();
            let on = zone.is_some_and(zone::Zone::enabled);
            let now = (key, on);
            let turned = self
                .keys
                .get(id)
                .is_some_and(|before| *before != now && (before.0.is_some() || now.0.is_some()));
            if turned {
                self.turns.insert(id.clone(), snapshot.revision.value());
            }
            self.keys.insert(id.clone(), now);
        }
    }

    /// Note how each secondary zone of `snapshot` asks its primaries, and move the channel turn
    /// ([`Generations::channel_turns`]) of each zone whose channel the revision changes. A zone
    /// noted for the first time keeps the turn 0. The cell of a zone that leaves moves, then goes,
    /// so a zone made again at the id takes a cell of its own, and a try of the zone before matches
    /// none.
    fn note_channels(&mut self, snapshot: &settings::live::Snapshot) {
        self.revoke_channels(snapshot);
        self.unsettled.clear();
        self.channels
            .retain(|id, _| snapshot.secondaries.contains(id));
        self.channel_turns
            .retain(|id, _| snapshot.secondaries.contains(id));
        for id in snapshot.secondaries.iter() {
            let now = snapshot.encrypted_secondaries.get(id).cloned();
            self.channel_turns.entry(id.clone()).or_default();
            self.channels.insert(id.clone(), now);
        }
    }

    /// Move the channel turn of each zone noted whose channel `snapshot` changes, or which
    /// `snapshot` holds as no secondary, and keep the notes. It runs before the query path takes
    /// `snapshot`, so no send of a try of the revision before passes its gate once the publish
    /// starts. It runs again at the note after the publish, in the same hold of the lock of the
    /// applier, so no try reads a turn between the two moves. The notes change only at that note:
    /// where the publish never comes, the next revision still compares with the revision in force.
    /// Gives each zone moved, with its cell and the turn before the move.
    fn revoke_channels(&mut self, snapshot: &settings::live::Snapshot) -> Vec<Moved> {
        let moved: Vec<(zone::ZoneId, ChannelTurn)> = self
            .channel_turns
            .iter()
            .filter(|(id, _)| {
                !snapshot.secondaries.contains(id)
                    || self.channels.get(*id).is_some_and(|before| {
                        before.as_ref() != snapshot.encrypted_secondaries.get(id)
                    })
            })
            .map(|(id, cell)| (id.clone(), cell.clone()))
            .collect();
        let mut out = Vec::with_capacity(moved.len());
        for (id, cell) in moved {
            let (before, turn) = (cell.now(), self.fresh_turn());
            cell.set(turn);
            let unsettled = self.unsettled.contains(&id);
            out.push(Moved {
                id,
                cell,
                before,
                turn,
                unsettled,
            });
        }
        out
    }

    /// Put back the turns of `moved`, a publish that never reached the query path. A zone that this
    /// publish marked unsettled is settled again: the revision in force is still the one that its
    /// tries read. A zone that an earlier publish left unsettled stays so, as the query path can
    /// still serve that publish.
    fn restore_channels(&mut self, moved: &[Moved]) {
        for moved in moved {
            if moved.cell.now() == moved.turn {
                moved.cell.set(moved.before);
            }
            if !moved.unsettled {
                self.unsettled.remove(&moved.id);
            }
        }
    }

    /// A value that no channel turn held before, counted from 1.
    fn fresh_turn(&mut self) -> u64 {
        self.last_turn += 1;
        self.last_turn
    }
}

/// The move of the channel turn of one zone before a publish: the zone, its cell, the turn before
/// the move, the turn that the move gave, and whether an earlier publish had left the zone
/// unsettled.
pub(in crate::command) struct Moved {
    id: zone::ZoneId,
    cell: ChannelTurn,
    before: u64,
    turn: u64,
    unsettled: bool,
}

/// A publish of `revision` after [`ZoneBook::revoke_channels`]: dropped before [`Publishing::done`],
/// as by a commit hook that panics, it ends the publish with [`ZoneBook::publish_unwound`].
pub(in crate::command) struct Publishing<'a> {
    book: &'a ZoneBook,
    live: Option<&'a settings::Live>,
    revision: u64,
    moved: Vec<Moved>,
    /// Whether the activation started: the commit that gives the revision to the query path.
    entered: std::cell::Cell<bool>,
    done: bool,
}

impl<'a> Publishing<'a> {
    /// Move the turns of `snapshot` before its activation ([`ZoneBook::revoke_channels`]), and
    /// watch its publish to `live`.
    pub(in crate::command) fn start(
        book: &'a ZoneBook,
        live: Option<&'a settings::Live>,
        snapshot: &settings::live::Snapshot,
    ) -> Self {
        let in_force = live.map(settings::Live::snapshot);
        let moved = book.revoke_channels(snapshot, in_force.as_deref());
        Self {
            book,
            live,
            revision: snapshot.revision.value(),
            moved,
            entered: std::cell::Cell::new(false),
            done: false,
        }
    }

    /// The activation starts: from here the query path may take the revision.
    pub(in crate::command) fn enter(&self) {
        self.entered.set(true);
    }

    /// The publish ended, and its note ran.
    pub(in crate::command) fn done(mut self) {
        self.done = true;
    }
}

impl Drop for Publishing<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.book
                .publish_unwound(self.live, (self.revision, &self.moved), self.entered.get());
        }
    }
}

/// The zones that a process holds stopped, or stopped for a difference, with the reason.
type Reasons = std::collections::HashMap<zone::ZoneId, Arc<str>>;

impl ZoneBook {
    /// Stop `id` for `reason`, and keep the first reason where it is stopped already.
    pub(in crate::command) fn stop_first(&self, id: &zone::ZoneId, reason: &Arc<str>) {
        self.stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(id.clone())
            .or_insert_with(|| Arc::clone(reason));
    }

    /// Stop each zone of `stops` as [`ZoneBook::stop_first`] does, under one lock, and run `f` on
    /// the map with that lock still held, so the caller reads it before any other writer can.
    pub(in crate::command) fn stop_first_all_then<R>(
        &self,
        stops: impl IntoIterator<Item = (zone::ZoneId, Arc<str>)>,
        f: impl FnOnce(&Reasons) -> R,
    ) -> R {
        let mut stopped = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (id, reason) in stops {
            stopped.entry(id).or_insert(reason);
        }
        f(&stopped)
    }

    /// Stop `id` for `reason`, and take the later reason where it is stopped already.
    pub(in crate::command) fn stop(&self, id: &zone::ZoneId, reason: Arc<str>) {
        self.stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), reason);
    }

    /// Stop each zone of `stops` as [`ZoneBook::stop`] does, under one lock, and run `f` on the
    /// map with that lock still held.
    pub(in crate::command) fn stop_all_then<R>(
        &self,
        stops: impl IntoIterator<Item = (zone::ZoneId, Arc<str>)>,
        f: impl FnOnce(&Reasons) -> R,
    ) -> R {
        let mut stopped = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        stopped.extend(stops);
        f(&stopped)
    }

    /// Keep `reason` as the cause of the stop of `id` for a difference of its journal.
    pub(in crate::command) fn differ(&self, id: &zone::ZoneId, reason: Arc<str>) {
        self.differing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), reason);
    }

    /// Keep each cause of `causes` as [`ZoneBook::differ`] does, under one lock.
    pub(in crate::command) fn differing_extend(
        &self,
        causes: impl IntoIterator<Item = (zone::ZoneId, Arc<str>)>,
    ) {
        self.differing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(causes);
    }

    /// Lift each stop whose reason `ends` names, for a caller that judges its zone again before
    /// anything is published.
    pub(in crate::command) fn lift_stops(&self, ends: impl Fn(&str) -> bool) {
        self.stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, reason| !ends(reason));
    }

    /// Forget each stop, and its cause of a difference, of a zone that `held` does not name.
    pub(in crate::command) fn forget_stops_except(&self, held: &dyn Fn(&zone::ZoneId) -> bool) {
        self.stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|id, _| held(id));
        // The cause of a stop goes with the stop.
        self.differing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|id, _| held(id));
    }

    /// The reason that `id` is stopped for, if this process holds it stopped.
    pub(in crate::command) fn stop_reason(&self, id: &zone::ZoneId) -> Option<Arc<str>> {
        self.stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    /// Whether this process holds `id` stopped.
    pub(in crate::command) fn is_stopped(&self, id: &zone::ZoneId) -> bool {
        self.stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(id)
    }

    /// Each zone that this process holds stopped, in no order.
    pub(in crate::command) fn stopped_ids(&self) -> Vec<zone::ZoneId> {
        self.stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    /// Run `f` on the stops with their lock held, for a reader that takes another lock under it
    /// and must see the stops as they are until it is done.
    pub(in crate::command) fn with_stopped<R>(&self, f: impl FnOnce(&Reasons) -> R) -> R {
        f(&self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// The reason that `id` is stopped for a difference of its journal, if it is.
    pub(in crate::command) fn differing_reason(&self, id: &zone::ZoneId) -> Option<Arc<str>> {
        self.differing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    /// Forget the prepared view, so no later writer takes it up.
    pub(in crate::command) fn forget_prepared(&self) {
        self.view_prepared.store(None);
    }

    /// The view that a writer built last and did not publish, if any.
    pub(in crate::command) fn prepared(&self) -> Option<Arc<view::ZoneView>> {
        self.view_prepared.load_full()
    }

    /// Keep `view` as the one that the next build of the same state takes up.
    pub(in crate::command) fn prepare(&self, view: Arc<view::ZoneView>) {
        self.view_prepared.store(Some(view));
    }

    /// Keep `problem` as why the last append of a thaw of `zone` failed, in place of an earlier one.
    pub(in crate::command) fn note_thaw_problem(&self, zone: &zone::ZoneId, problem: &str) {
        *self
            .thaw_problem
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((zone.clone(), problem.to_owned()));
    }

    /// Take the problem of the last thaw, whichever zone it was for, and give it where it is the
    /// problem of `zone`: the note goes either way, so a later thaw never reads an old one.
    pub(in crate::command) fn take_thaw_problem(&self, zone: &zone::ZoneId) -> Option<String> {
        self.thaw_problem
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .filter(|(failed, _)| failed == zone)
            .map(|(_, problem)| problem)
    }
}

impl ZoneBook {
    /// The copy of zone `id` that the book holds.
    pub(in crate::command) fn held_copy(&self, id: &zone::ZoneId) -> Option<HeldCopy> {
        self.held_copies().get(id).cloned()
    }

    /// Hold `held` as the copy of zone `id`, in place of the copy before. `held` keeps the cell of
    /// its own deadline, which its zone answers by: the cell of a copy that it replaces stays
    /// with that copy, and the task reads the new cell from the book after the try.
    pub(in crate::command) fn keep_copy(&self, id: &zone::ZoneId, held: HeldCopy) {
        self.held_copies().insert(id.clone(), held);
    }

    /// Keep the copy of each zone that `keep` names, and drop the others.
    pub(in crate::command) fn retain_copies(
        &self,
        keep: impl Fn(&zone::ZoneId, &HeldCopy) -> bool,
    ) {
        self.held_copies().retain(|id, held| keep(id, held));
    }

    /// The octets that the copies hold ([`zone::copy::Copy::footprint`]).
    pub(in crate::command) fn copies_footprint(&self) -> usize {
        self.held_copies()
            .values()
            .map(|held| held.copy().footprint())
            .fold(0, usize::saturating_add)
    }

    /// Note the generation of each secondary zone of `snapshot`, a revision just published
    /// ([`Generations::note`]).
    pub(in crate::command) fn note_generations(&self, snapshot: &settings::live::Snapshot) {
        self.generations_held().note(snapshot);
    }

    /// The generation of the secondary zone `id` in `published`, the revision in force under the
    /// lock of the applier, with its apex, or `None` where it holds no such zone. It writes
    /// nothing, but seeds the generations from `published` where no revision noted them since the
    /// start: the caller gives the revision in force, never an older one.
    pub(in crate::command) fn generation_of(
        &self,
        published: &settings::live::Snapshot,
        id: &zone::ZoneId,
    ) -> Option<(dns_proto::Name<'static>, u64)> {
        let mut generations = self.generations_held();
        if !generations.written {
            generations.note(published);
        }
        generations.held.get(id).cloned()
    }

    /// The key turn of the secondary zone `id` ([`Generations::turns`]) in `published`, the
    /// revision in force under the lock of the applier. It seeds the notes from `published` where
    /// no revision noted them since the start, as [`ZoneBook::generation_of`] does.
    pub(in crate::command) fn key_turn_of(
        &self,
        published: &settings::live::Snapshot,
        id: &zone::ZoneId,
    ) -> u64 {
        let mut generations = self.generations_held();
        if !generations.written {
            generations.note(published);
        }
        generations.turns.get(id).copied().unwrap_or(0)
    }

    /// The channel turn of the secondary zone `id` in `published`, the revision in force under the
    /// lock of the applier, with its cell. It seeds the notes from `published` where no revision
    /// noted them since the start, as [`ZoneBook::generation_of`] does.
    pub(in crate::command) fn channel_turn_of(
        &self,
        published: &settings::live::Snapshot,
        id: &zone::ZoneId,
    ) -> (u64, ChannelTurn) {
        let mut generations = self.generations_held();
        if !generations.written {
            generations.note(published);
        }
        let cell = generations
            .channel_turns
            .entry(id.clone())
            .or_default()
            .clone();
        (cell.now(), cell)
    }

    /// The channel turn that a try of the secondary zone `id` gets, with its cell, where the try
    /// asks its primaries over `asked`, `None` for plain ones. `published` is the revision in
    /// force under the lock of the applier, which seeds the notes as
    /// [`ZoneBook::channel_turn_of`] does. The try gets the turn of the cell only where `asked` is
    /// the channel noted for the zone and no publish that unwound left the zone unsettled. Else
    /// it gets a turn that no cell holds, also where the notes hold no channel for the zone, so
    /// each send of the try fails its gate. The compare and the read of the turn sit in one hold
    /// of the notes, which each move of a turn holds too, so no move falls between them.
    pub(in crate::command) fn channel_grant(
        &self,
        published: &settings::live::Snapshot,
        id: &zone::ZoneId,
        asked: Option<&settings::zones::EncryptedPrimaries>,
    ) -> (u64, ChannelTurn) {
        let mut generations = self.generations_held();
        if !generations.written {
            generations.note(published);
        }
        let cell = generations
            .channel_turns
            .entry(id.clone())
            .or_default()
            .clone();
        // An absent note is not a plain one: a zone that no revision noted gets no turn.
        let noted = generations.channels.get(id).map(Option::as_ref) == Some(asked);
        let turn = match noted && !generations.unsettled.contains(id) {
            true => cell.now(),
            false => REVOKED,
        };
        (turn, cell)
    }

    /// Move the channel turn of each secondary zone whose channel `snapshot`, a revision about to
    /// be published, changes, or which it holds no more ([`Generations::revoke_channels`]), before
    /// the query path takes it. The zones moved are unsettled until the note after the publish.
    /// Where no revision was noted since the start, the notes are seeded first from `in_force`, the
    /// revision that `Live` holds, as [`ZoneBook::channel_turn_of`] seeds them. So a publish that
    /// unwinds before any read still leaves its zones unsettled.
    pub(in crate::command) fn revoke_channels(
        &self,
        snapshot: &settings::live::Snapshot,
        in_force: Option<&settings::live::Snapshot>,
    ) -> Vec<Moved> {
        let mut generations = self.generations_held();
        if !generations.written {
            let Some(in_force) = in_force else {
                return Vec::new();
            };
            generations.note(in_force);
        }
        let moved = generations.revoke_channels(snapshot);
        generations
            .unsettled
            .extend(moved.iter().map(|moved| moved.id.clone()));
        moved
    }

    /// The end of a publish of `revision` that unwound after [`ZoneBook::revoke_channels`] moved
    /// `moved`:
    ///
    /// - Where `live` holds the revision, it serves, and its note runs as after a publish: the
    ///   generations, the keys and the channels of its secondaries.
    /// - Where the activation never `entered`, the query path never took the revision, so the one
    ///   in force still serves: the turns go back, and a try of it sends again.
    /// - Else the query path may serve either revision, so the zones moved stay unsettled, and
    ///   each try of them gets a turn that no cell holds until a later note.
    pub(in crate::command) fn publish_unwound(
        &self,
        live: Option<&settings::Live>,
        (revision, moved): (u64, &[Moved]),
        entered: bool,
    ) {
        let published = live.map(settings::Live::snapshot);
        match published {
            Some(published) if published.revision == revision => {
                self.generations_held().note(&published);
            }
            _ if !entered => self.generations_held().restore_channels(moved),
            _ => {}
        }
    }

    /// Give the secondary zone `id` at `apex` the generation `revision`, a revision just
    /// activated that makes it a new zone at the same apex: a fresh member of the sync of a
    /// catalog zone. A try that started for the zone before is refused, and the refresh task
    /// follows it as a new zone.
    pub(in crate::command) fn renew_generation(
        &self,
        id: &zone::ZoneId,
        apex: &dns_proto::Name<'static>,
        revision: u64,
    ) {
        self.generations_held()
            .held
            .insert(id.clone(), (apex.clone(), revision));
    }

    fn generations_held(&self) -> std::sync::MutexGuard<'_, Generations> {
        self.generations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The book of the local root.
    pub(in crate::command) fn root(&self) -> std::sync::MutexGuard<'_, RootBook> {
        self.root
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn held_copies(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<zone::ZoneId, HeldCopy>> {
        self.copies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The apex of the zone `id` of the operator in `snapshot`.
fn apex_in<'s>(
    snapshot: &'s settings::live::Snapshot,
    id: &zone::ZoneId,
) -> Option<&'s dns_proto::Name<'static>> {
    snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
        .map(zone::Zone::apex)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::ZoneBook;

    fn id(text: &str) -> zone::ZoneId {
        zone::ZoneId::new(text).expect("a zone id")
    }

    #[test]
    fn a_thaw_problem_is_given_to_its_zone_once() {
        let book = ZoneBook::default();
        book.note_thaw_problem(&id("a-test"), "the disk is full");
        assert_eq!(
            book.take_thaw_problem(&id("a-test")).as_deref(),
            Some("the disk is full")
        );
        assert_eq!(book.take_thaw_problem(&id("a-test")), None);
    }

    #[test]
    fn a_take_for_another_zone_gives_none_and_takes_the_note() {
        let book = ZoneBook::default();
        book.note_thaw_problem(&id("a-test"), "the disk is full");
        assert_eq!(book.take_thaw_problem(&id("b-test")), None);
        // The note goes with that take, as it did before the book held it, so a later thaw of
        // the first zone reads no old problem.
        assert_eq!(book.take_thaw_problem(&id("a-test")), None);
    }

    #[test]
    fn a_later_note_replaces_the_earlier_one() {
        let book = ZoneBook::default();
        book.note_thaw_problem(&id("a-test"), "first");
        book.note_thaw_problem(&id("b-test"), "second");
        assert_eq!(book.take_thaw_problem(&id("a-test")), None);
    }

    fn reason(text: &str) -> std::sync::Arc<str> {
        std::sync::Arc::from(text)
    }

    fn reason_of(book: &ZoneBook, text: &str) -> Option<String> {
        book.stopped
            .lock()
            .expect("the lock")
            .get(&id(text))
            .map(|found| found.to_string())
    }

    #[test]
    fn stop_first_keeps_the_first_reason_and_stop_takes_the_later() {
        let book = ZoneBook::default();
        book.stop_first(&id("a-test"), &reason("first"));
        book.stop_first(&id("a-test"), &reason("second"));
        assert_eq!(reason_of(&book, "a-test").as_deref(), Some("first"));
        book.stop(&id("a-test"), reason("third"));
        assert_eq!(reason_of(&book, "a-test").as_deref(), Some("third"));
    }

    /// Break: each stop of the process goes.
    #[test]
    fn lift_stops_leaves_each_other_reason() {
        let book = ZoneBook::default();
        book.stop(&id("a-test"), reason("signing-files: a change is open"));
        book.stop(&id("b-test"), reason("journal: signing-files"));
        book.differ(&id("b-test"), reason("journal"));
        book.lift_stops(|why| why.starts_with("signing-files"));
        assert_eq!(reason_of(&book, "a-test"), None);
        assert!(reason_of(&book, "b-test").is_some());
        assert!(book.differing_reason(&id("b-test")).is_some());
    }

    #[test]
    fn stop_first_all_then_keeps_each_first_reason_and_runs_on_the_map() {
        let book = ZoneBook::default();
        book.stop(&id("a-test"), reason("old"));
        let seen = book.stop_first_all_then(
            [
                (id("a-test"), reason("new")),
                (id("b-test"), reason("one")),
                (id("b-test"), reason("two")),
            ],
            |map| {
                (
                    map.get(&id("a-test")).map(ToString::to_string),
                    map.get(&id("b-test")).map(ToString::to_string),
                    map.len(),
                )
            },
        );
        assert_eq!(seen, (Some("old".into()), Some("one".into()), 2));
    }

    #[test]
    fn stop_all_then_takes_the_later_reason_and_runs_on_the_map() {
        let book = ZoneBook::default();
        book.stop(&id("a-test"), reason("old"));
        let seen = book.stop_all_then(
            [
                (id("a-test"), reason("new")),
                (id("b-test"), reason("one")),
                (id("b-test"), reason("two")),
            ],
            |map| {
                (
                    map.get(&id("a-test")).map(ToString::to_string),
                    map.get(&id("b-test")).map(ToString::to_string),
                )
            },
        );
        assert_eq!(seen, (Some("new".into()), Some("two".into())));
    }

    #[test]
    fn differ_and_differing_extend_keep_the_later_cause() {
        let book = ZoneBook::default();
        book.differ(&id("a-test"), reason("one"));
        book.differing_extend([(id("a-test"), reason("two")), (id("b-test"), reason("x"))]);
        let held = book.differing.lock().expect("the lock");
        assert_eq!(held.get(&id("a-test")).map(|r| &**r), Some("two"));
        assert_eq!(held.get(&id("b-test")).map(|r| &**r), Some("x"));
    }

    #[test]
    fn forget_stops_except_drops_a_stop_and_its_cause_of_a_zone_not_held() {
        let book = ZoneBook::default();
        for name in ["a-test", "b-test"] {
            book.stop(&id(name), reason("r"));
            book.differ(&id(name), reason("d"));
        }
        book.forget_stops_except(&|zone| *zone == id("a-test"));
        assert_eq!(reason_of(&book, "a-test").as_deref(), Some("r"));
        assert_eq!(reason_of(&book, "b-test"), None);
        let differing = book.differing.lock().expect("the lock");
        assert!(differing.contains_key(&id("a-test")) && !differing.contains_key(&id("b-test")));
    }

    #[test]
    fn stop_reason_gives_the_reason_of_a_stopped_zone_only() {
        let book = ZoneBook::default();
        assert_eq!(book.stop_reason(&id("a-test")), None);
        book.stop(&id("a-test"), reason("why"));
        assert_eq!(book.stop_reason(&id("a-test")).as_deref(), Some("why"));
        assert_eq!(book.stop_reason(&id("b-test")), None);
    }

    #[test]
    fn is_stopped_follows_the_stops_and_not_the_differing_causes() {
        let book = ZoneBook::default();
        assert!(!book.is_stopped(&id("a-test")));
        book.differ(&id("a-test"), reason("d"));
        assert!(!book.is_stopped(&id("a-test")));
        book.stop(&id("a-test"), reason("why"));
        assert!(book.is_stopped(&id("a-test")));
        assert!(!book.is_stopped(&id("b-test")));
    }

    #[test]
    fn stopped_ids_lists_each_stopped_zone_once() {
        let book = ZoneBook::default();
        assert!(book.stopped_ids().is_empty());
        book.stop(&id("a-test"), reason("one"));
        book.stop(&id("a-test"), reason("two"));
        book.stop(&id("b-test"), reason("three"));
        book.differ(&id("c-test"), reason("d"));
        let mut ids = book.stopped_ids();
        ids.sort();
        assert_eq!(ids, vec![id("a-test"), id("b-test")]);
    }

    #[test]
    fn differing_reason_gives_the_cause_and_not_the_stop_reason() {
        let book = ZoneBook::default();
        book.stop(&id("a-test"), reason("stop"));
        assert_eq!(book.differing_reason(&id("a-test")), None);
        book.differ(&id("a-test"), reason("differs"));
        assert_eq!(
            book.differing_reason(&id("a-test")).as_deref(),
            Some("differs")
        );
        assert_eq!(book.differing_reason(&id("b-test")), None);
    }

    #[test]
    fn with_stopped_runs_on_the_map_that_stop_wrote() {
        let book = ZoneBook::default();
        book.stop(&id("a-test"), reason("old"));
        book.stop(&id("a-test"), reason("new"));
        book.stop_first(&id("b-test"), &reason("first"));
        let seen = book.with_stopped(|map| {
            let mut all: Vec<_> = map
                .iter()
                .map(|(id, r)| (id.clone(), r.to_string()))
                .collect();
            all.sort();
            all
        });
        assert_eq!(
            seen,
            vec![
                (id("a-test"), "new".to_owned()),
                (id("b-test"), "first".to_owned())
            ]
        );
    }

    /// The encrypted primaries of a secondary that asks `primaries` with the lines `rest`.
    fn encrypted(primaries: &str, rest: &str) -> settings::zones::EncryptedPrimaries {
        let text = format!(
            "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"{primaries}\"]\n{rest}"
        );
        let raw: settings::raw::Zone = toml::from_str(&text).expect("a zone.toml");
        let meta = settings::zones::validate_meta(&raw, std::path::Path::new("zone.toml"))
            .expect("a valid zone.toml");
        let settings::zones::ZoneKind::Secondary(secondary) = meta.kind() else {
            panic!("a secondary");
        };
        secondary.channel().encrypted().expect("encrypted").clone()
    }

    /// The grant of a channel turn, the fourth form beside the three of a publish: a zone whose
    /// channel no revision noted gets a turn that no cell holds, for a plain try and for an
    /// encrypted one. A zone noted plain gives the turn of its cell to a plain try alone, a zone
    /// noted encrypted to a try of the same entries, pins and flag alone, and an unsettled zone to
    /// no try. Break: an absent note read as a plain one (`flatten`).
    #[test]
    fn a_grant_takes_the_noted_channel_of_a_settled_zone_alone() {
        let book = ZoneBook::default();
        let published = settings::Live::starting().snapshot();
        let tls = encrypted("tls://192.0.2.53", "");
        let (plain, noted, unnoted) = (id("plain-test"), id("tls-test"), id("none-test"));
        {
            let mut generations = book.generations_held();
            generations.written = true;
            generations.channels.insert(plain.clone(), None);
            generations
                .channels
                .insert(noted.clone(), Some(tls.clone()));
        }
        let granted = |zone: &zone::ZoneId, asked: Option<&settings::zones::EncryptedPrimaries>| {
            let (turn, cell) = book.channel_grant(&published, zone, asked);
            turn == cell.now()
        };
        assert!(!granted(&unnoted, None), "a plain try of no note");
        assert!(
            !granted(&unnoted, Some(&tls)),
            "an encrypted try of no note"
        );
        assert!(granted(&plain, None));
        assert!(!granted(&plain, Some(&tls)));
        assert!(granted(&noted, Some(&tls)));
        assert!(!granted(&noted, None));
        for other in [
            encrypted("tls://192.0.2.54", ""),
            encrypted("tls://192.0.2.53", "primary_client_certificate = true\n"),
            encrypted(
                "tls://192.0.2.53",
                &format!("primary_pins = [\"{}\"]\n", dns_proto::KeyPin::new([1; 32])),
            ),
        ] {
            assert!(!granted(&noted, Some(&other)), "{other:?}");
        }
        book.generations_held().unsettled.insert(noted.clone());
        assert!(!granted(&noted, Some(&tls)), "an unsettled zone");
    }

    #[test]
    fn with_stopped_holds_the_lock_while_it_runs() {
        let book = ZoneBook::default();
        book.with_stopped(|_| {
            assert!(book.stopped.try_lock().is_err());
        });
        assert!(book.stopped.try_lock().is_ok());
    }
}
