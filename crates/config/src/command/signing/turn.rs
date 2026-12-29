//! What one turn of a change has from the runs before it, and what it asks for.

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use dns_proto::Name;
use sha2::{Digest as _, Sha256};
use state::{EndsMark, Permission, SigningHold};
use tadoru_core::{Acting, CommandId};
use zone::{Zone, ZoneId};
use zone_store::zone_clock::{Ask, SharedClock, SigningTime};

pub(in crate::command) use super::admission::{Asker, NoPass, Until};
use super::keys::Brings;
use super::preview::KeySeen;
use super::renew::NotRenewed;
use super::run::{
    Attempt, JournalPlace, MadeRun, Making, Outcome, RunInput, Runner, SizeInput, SizeKey, Sizes,
    SourceKey, TurnBudget, Turned, Work,
};
pub(in crate::command) use super::run::{Hands, NotRun};
use super::transition::Way;
pub(in crate::command) use super::unsettled::InRuns;
use crate::command::applying::Books;
use crate::command::journal::updates::GenerationReplay;
use crate::command::witness::system_time;
use crate::command::{CommandError, ConfigManager, Payload};
use crate::gate::GateGuard;
use crate::generation::FileSet;

/// One turn, which the parts of a change share. A part that finds no answer here asks for it and ends
/// with [`CommandError::Busy`], and nobody hears that error: the turn ends with its questions.
pub(crate) struct Turn<'h> {
    brings: Option<&'h dyn Brings>,
    says: RefCell<Option<String>>,
    hands: RefCell<&'h mut Hands>,
    /// Of a write to one journal.
    pub(super) runs: Option<&'h InRuns>,
    sizes: RefCell<Vec<SizeInput>>,
    works: RefCell<Vec<Work>>,
    ended: Cell<bool>,
    permit: RefCell<Option<Permit>>,
    old_ds: RefCell<Option<OldDsGone>>,
}

/// The word of a person that no parent and no cache has the DS record of an old key of `apex` any more,
/// for a first signature by `command`.
#[derive(Debug, Clone)]
pub(in crate::command) struct OldDsGone {
    pub(super) command: CommandId,
    pub(super) apex: Name<'static>,
    /// The mark of the ends that the person saw.
    pub(super) mark: EndsMark,
    pub(super) acting: Acting,
    /// The id of the audit row of this word.
    pub(super) audit: [u8; 16],
    /// The ends, as the person saw them.
    pub(super) shown: String,
}

/// What an override permits: its command ends the signing of its name, on the hold that the person saw.
/// A turn keeps it, so it goes with the lock under which it was judged.
pub(super) struct Permit {
    pub(super) command: CommandId,
    pub(super) apex: Name<'static>,
    pub(super) hold: Option<SigningHold>,
    /// The key file that the person saw at the place of the zone.
    pub(super) key: KeySeen,
    /// The zone that goes with its signing. With none, the zone at the name goes on with no signature.
    pub(super) deletes: Option<ZoneId>,
    /// The id of the audit row of the override.
    pub(super) audit: [u8; 16],
}

impl<'h> Turn<'h> {
    pub(in crate::command) fn new(hands: &'h mut Hands) -> Self {
        Self {
            brings: None,
            says: RefCell::default(),
            hands: RefCell::new(hands),
            runs: None,
            sizes: RefCell::default(),
            works: RefCell::default(),
            ended: Cell::default(),
            permit: RefCell::default(),
            old_ds: RefCell::default(),
        }
    }

    /// Let the command of `gone` sign its name first, though its signing ended before.
    pub(super) fn answers(&self, gone: OldDsGone) {
        *self.old_ds.borrow_mut() = Some(gone);
    }

    /// The word of the person who asked for `command`, where this turn has one.
    pub(super) fn old_ds_gone(&self, command: &CommandId) -> Option<OldDsGone> {
        let gone = self.old_ds.borrow();
        gone.as_ref()
            .filter(|gone| gone.command == *command)
            .cloned()
    }

    /// Let the change of this turn end one signing, by an override that has its audit row.
    pub(super) fn permits(&self, permit: Permit) {
        *self.permit.borrow_mut() = Some(permit);
    }

    /// The permission of `command` to end the signing of `apex` while `hold` stands, or `None` where the
    /// override of this turn is about something else. It is for one key file and one way out alone,
    /// because the person was told what becomes of the zone.
    pub(super) fn permission(
        &self,
        command: &CommandId,
        apex: &Name<'_>,
        hold: Option<&SigningHold>,
    ) -> Option<(Permission, KeySeen, Way)> {
        let permit = self.permit.borrow();
        let permit = permit.as_ref().filter(|permit| {
            permit.command == *command && permit.apex == *apex && permit.hold.as_ref() == hold
        });
        permit.map(|permit| {
            let way = if permit.deletes.is_some() {
                Way::Gone
            } else {
                Way::Off
            };
            (Permission::asked(permit.audit), permit.key, way)
        })
    }

    /// The zone that `command` deletes by an override, whose person was told that a freeze of it can be
    /// lost. No other change has this permission.
    pub(in crate::command) fn deletes(&self, command: &CommandId) -> Option<ZoneId> {
        let permit = self.permit.borrow();
        let permit = permit.as_ref().filter(|permit| permit.command == *command);
        permit.and_then(|permit| permit.deletes.clone())
    }

    /// The keys that the change brings for one of its zones.
    pub(in crate::command) fn brings(&self) -> Option<&'h dyn Brings> {
        self.brings
    }

    /// Give the row of the command these words in place of the ones of its payload, which does not say
    /// all that was asked for.
    pub(super) fn says(&self, words: String) {
        *self.says.borrow_mut() = Some(words);
    }

    /// What the row of the command says that it asked for, where `payload` is its change.
    pub(in crate::command) fn summary_of(&self, payload: &Payload) -> String {
        let own = self.says.borrow();
        own.clone()
            .unwrap_or_else(|| crate::command::withheld::summary_of(payload))
    }

    /// Say that a command ended before its row, for a cause that is not the command: the stop, or a
    /// clock that allows no signature.
    pub(in crate::command) fn ends(&self) {
        self.ended.set(true);
    }

    pub(in crate::command) fn has_ended(&self) -> bool {
        self.ended.get()
    }

    /// Whether each later command of a pass waits for another pass.
    pub(in crate::command) fn holds_the_rest(&self) -> bool {
        self.has_ended() || self.asks()
    }

    /// One judgment of a set begins, for the tests.
    pub(in crate::command) fn judges(&self) {
        super::run::hooks::read("judgment");
    }

    pub(in crate::command) fn asks(&self) -> bool {
        !self.sizes.borrow().is_empty() || !self.works.borrow().is_empty()
    }

    /// Take each question back.
    pub(in crate::command) fn asks_no_more(&self) {
        self.sizes.borrow_mut().clear();
        self.works.borrow_mut().clear();
    }

    /// What is known of `source` for `key`, or `None` where the turn asks for it now.
    pub(super) fn sizes(&self, key: SizeKey, source: &Arc<Zone>) -> Option<Sizes> {
        if let Some(sizes) = self.hands.borrow_mut().sizes(&key, source) {
            return Some(sizes);
        }
        let mut asked = self.sizes.borrow_mut();
        if asked.iter().all(|own| own.key != key) {
            asked.push(SizeInput {
                key,
                source: Arc::clone(source),
            });
        }
        None
    }

    /// The version of `input`, or `None` where the turn asks for it now.
    pub(super) fn version(
        &self,
        input: RunInput,
        at: &SigningTime,
        stop: &dyn Fn() -> bool,
    ) -> Result<Option<MadeRun>, NoPass> {
        let header = input.header();
        let making = self.hands.borrow_mut().version(Box::new(input), at, stop)?;
        let run = match making {
            Making::Outside(input) => {
                self.works.borrow_mut().push(Work::Version(input));
                return Ok(None);
            }
            Making::Made(run) => run,
        };
        let fits = match &run.outcome {
            // An error here is one of the write too, which says it.
            Outcome::New(new) => new.file.fits(&header).unwrap_or(true),
            Outcome::Same | Outcome::Failed(_) => true,
        };
        if !fits {
            self.works.borrow_mut().push(Work::File(run, header));
            return Ok(None);
        }
        Ok(Some(*run))
    }

    /// Whether an earlier turn proved that the directory of the zone `id` takes a signed version.
    pub(super) fn has_place(&self, id: &ZoneId) -> bool {
        self.hands.borrow().has_place(id)
    }

    pub(super) fn found_place(&self, id: &ZoneId) {
        self.hands.borrow_mut().found_place(id);
    }

    /// Give `run` back for the next look of this turn.
    pub(super) fn keep(&self, run: MadeRun) {
        self.hands.borrow_mut().keep(run);
    }

    /// The questions of the turn, or `None` where it had each answer.
    pub(super) fn into_asked<T>(self) -> Option<Turned<T>> {
        let (sizes, works) = (self.sizes.into_inner(), self.works.into_inner());
        match (sizes.is_empty(), works.is_empty()) {
            (false, _) => {
                // A run of a turn that also asks for a size comes back with that turn.
                let hands = self.hands.into_inner();
                for work in works {
                    if let Work::File(run, _) = work {
                        hands.keep(*run);
                    }
                }
                Some(Turned::Sizes(sizes))
            }
            (true, false) => Some(Turned::Needs(works)),
            (true, true) => None,
        }
    }
}

/// What the source `zone` of a new set was made from: `files`, and its journal as `replay` found it.
/// Two equal keys give the same source. A zone whose journal nothing names is named by its content.
pub(super) fn source_key(files: &FileSet, replay: &GenerationReplay, zone: &Zone) -> SourceKey {
    let id = zone.id();
    let Some(journal) = replay.replayed_to(id) else {
        return SourceKey::Content(zone.source_digest().octets());
    };
    let directory = Path::new(crate::ZONES_DIR).join(id.as_str());
    let server = Path::new(settings::server::FILE);
    let mut hasher = Sha256::new();
    let mut part = |octets: &[u8]| {
        hasher.update((octets.len() as u64).to_be_bytes());
        hasher.update(octets);
    };
    for (path, (octets, _)) in files {
        if path == server || path.starts_with(&directory) {
            part(path.as_os_str().as_encoded_bytes());
            part(octets);
        }
    }
    // The gate of the serials can move the serial of a source after its files were read.
    part(&zone.soa().serial.value().to_be_bytes());
    if let Some((place, _)) = journal {
        part(&place.journal);
    }
    SourceKey::Files {
        zone: id.clone(),
        files: hasher.finalize().into(),
        journal: journal.map(|(place, history)| JournalPlace {
            sequence: place.sequence,
            history,
        }),
    }
}

/// Why a turn ended, of a change whose own errors are `E`.
pub(super) enum Ended<E> {
    Own(E),
    NotRun(NotRun),
}

impl<E> From<NotRun> for Ended<E> {
    fn from(error: NotRun) -> Self {
        Self::NotRun(error)
    }
}

/// The lock of the applier, held for one turn.
pub(crate) type Held<'m> = GateGuard<'m, Books>;

/// How one turn ended for its caller.
enum Took<T> {
    /// The whole change ended with it, or it said what it needs.
    Ended(T),
    /// A pass over many commands did what it could, and the next one does what is left.
    Partly,
}

/// Who waits for a change in turns.
#[derive(Clone, Copy)]
pub(in crate::command) struct Waiter<'a> {
    pub(in crate::command) asker: Asker,
    /// What ends its waits of now.
    pub(in crate::command) until: &'a dyn Fn() -> Until,
    /// A run has the place and begins now. `false` where nobody waits for the change any more, so
    /// there is no run and no change.
    pub(in crate::command) placed: &'a dyn Fn() -> bool,
}

impl Waiter<'_> {
    /// A caller that waits until the end.
    pub(in crate::command) const COMMAND: Waiter<'static> = Waiter {
        asker: Asker::Command,
        until: &|| Until { deadline: None },
        placed: &|| true,
    };
}

/// A time that the first turn of a write reads and each later one takes: another time gives another
/// serial, and then no run fits.
#[derive(Default)]
pub(in crate::command) struct FirstTime(Cell<Option<i64>>);

impl FirstTime {
    pub(in crate::command) fn or(&self, read: impl FnOnce() -> i64) -> i64 {
        let time = self.0.get().unwrap_or_else(read);
        self.0.set(Some(time));
        time
    }
}

/// Changes in turns: each turn takes the lock and applies them whole.
struct Commands<'m, 'k, F> {
    manager: &'m ConfigManager,
    waiter: Waiter<'k>,
    brings: Option<&'k dyn Brings>,
    runs: Option<&'k InRuns>,
    apply: F,
    turns: usize,
}

impl<'m, T, F> Attempt for Commands<'m, '_, F>
where
    F: FnMut(Held<'m>, &Turn<'_>) -> Result<Took<T>, CommandError>,
{
    type Done = T;
    type Error = Ended<CommandError>;

    fn turn(&mut self, hands: &mut Hands) -> Result<Turned<T>, Self::Error> {
        let manager = self.manager;
        // The first one waits as each writer does. A later one has versions, and its wait can end.
        let guard = match self.turns {
            0 => manager.applier.lock(),
            _ => {
                let runner = manager.runner(TurnBudget::full());
                let guard = runner.hold_until(self.until(), &manager.applier);
                guard.map_err(NotRun::from)?
            }
        };
        self.turns += 1;
        let turn = Turn {
            brings: self.brings,
            runs: self.runs,
            ..Turn::new(hands)
        };
        match ((self.apply)(guard, &turn), turn.into_asked()) {
            (Err(CommandError::Busy) | Ok(Took::Partly), Some(asked)) => Ok(asked),
            (Ok(Took::Ended(done)), _) => Ok(Turned::Done(done)),
            (Ok(Took::Partly), None) => Err(Ended::Own(CommandError::Busy)),
            (Err(error), _) => Err(Ended::Own(error)),
        }
    }

    fn time(&mut self, input: &RunInput) -> Result<SigningTime, Self::Error> {
        hooks::run_begins(self.manager);
        let Some(clock) = self.manager.signing_clock.get() else {
            let zone = input.source.id().clone();
            let why = NotRenewed::ClockStopped.to_string();
            return Err(NotRun::NoTime { zone, why }.into());
        };
        let time = self.manager.time_of_run(clock, input);
        time.map_err(Ended::NotRun)
    }

    fn placed(&mut self) -> Result<(), Self::Error> {
        match (self.waiter.placed)() {
            true => Ok(()),
            false => Err(NotRun::from(NoPass::Late).into()),
        }
    }

    fn until(&self) -> Until {
        (self.waiter.until)()
    }
}

impl ConfigManager {
    pub(super) fn runner(&self, budget: TurnBudget) -> Runner<'_> {
        Runner {
            admission: &self.admission,
            state_root: &self.roots.state.path,
            budget,
        }
    }

    /// Apply a command in turns, where `apply` is one turn with the lock that it gets. What is too
    /// long for the lock runs between two turns, with no lock.
    ///
    /// # Errors
    ///
    /// Those of `apply`, and [`CommandError::Busy`] where the runs never fit. Nothing of the command
    /// is recorded then.
    pub(in crate::command) fn in_turns<'m, T>(
        &'m self,
        mut apply: impl FnMut(Held<'m>, &Turn<'_>) -> Result<T, CommandError>,
    ) -> Result<T, CommandError> {
        self.turns_of(None, |held, turn| apply(held, turn).map(Took::Ended))
    }

    /// [`ConfigManager::in_turns`] for a change that brings the keys of `brings`.
    ///
    /// # Errors
    ///
    /// Those of [`ConfigManager::in_turns`].
    pub(super) fn in_turns_with<'m, T>(
        &'m self,
        brings: &dyn Brings,
        mut apply: impl FnMut(Held<'m>, &Turn<'_>) -> Result<T, CommandError>,
    ) -> Result<T, CommandError> {
        self.turns_of(Some(brings), |held, turn| {
            apply(held, turn).map(Took::Ended)
        })
    }

    /// Take passes over the configuration root, where `pass` is one with the lock that it gets. A
    /// command of a pass that needs work with no lock waits, and so does each one after it. Then the
    /// work runs, where `can_run` allows it, and the next pass begins at once. `each` gets what a
    /// pass gave, with no lock held.
    ///
    /// # Errors
    ///
    /// Those of `pass`, and [`CommandError::Busy`] where a command still waits.
    pub(crate) fn in_passes<'m, T>(
        &'m self,
        can_run: bool,
        mut pass: impl FnMut(Held<'m>, &Turn<'_>) -> Result<T, CommandError>,
        mut each: impl FnMut(T),
    ) -> Result<(), CommandError> {
        self.turns_of(None, |held, turn| {
            each(pass(held, turn)?);
            match (turn.asks(), can_run) {
                (false, _) => Ok(Took::Ended(())),
                (true, true) => Ok(Took::Partly),
                (true, false) => {
                    turn.asks_no_more();
                    Err(CommandError::Busy)
                }
            }
        })
    }

    /// Write to the journal of one zone in turns, where `write` is one turn with the lock that it gets.
    /// What a turn gives that asks for work goes nowhere. The zone is in `runs` from the first turn that
    /// asks, for as long as the caller has it.
    ///
    /// # Errors
    ///
    /// Why there was no run. Nothing of the write is recorded then.
    pub(in crate::command) fn write_in_turns<'m, T>(
        &'m self,
        waiter: Waiter<'_>,
        runs: &InRuns,
        mut write: impl FnMut(Held<'m>, &Turn<'_>) -> T,
    ) -> Result<T, NotRun> {
        let ended = self.take_turns(waiter, (None, Some(runs)), |held, turn| {
            let given = write(held, turn);
            match turn.asks() {
                true => Err(CommandError::Busy),
                false => Ok(Took::Ended(given)),
            }
        });
        ended.map_err(|ended| match ended {
            Ended::NotRun(error) => error,
            Ended::Own(_) => NoPass::Busy.into(),
        })
    }

    fn turns_of<'m, T>(
        &'m self,
        brings: Option<&dyn Brings>,
        apply: impl FnMut(Held<'m>, &Turn<'_>) -> Result<Took<T>, CommandError>,
    ) -> Result<T, CommandError> {
        match self.take_turns(Waiter::COMMAND, (brings, None), apply) {
            Ok(done) => Ok(done),
            Err(Ended::Own(error)) => Err(error),
            Err(Ended::NotRun(error)) => Err(self.not_run(error)),
        }
    }

    fn take_turns<'m, T>(
        &'m self,
        waiter: Waiter<'_>,
        (brings, runs): (Option<&dyn Brings>, Option<&InRuns>),
        apply: impl FnMut(Held<'m>, &Turn<'_>) -> Result<Took<T>, CommandError>,
    ) -> Result<T, Ended<CommandError>> {
        let mut attempt = Commands {
            manager: self,
            waiter,
            brings,
            runs,
            apply,
            turns: 0,
        };
        let runner = self.runner(TurnBudget::full());
        let ended = runner.with_runs(waiter.asker, &mut attempt);
        self.free_versions();
        hooks::turns_ended(self);
        ended
    }

    /// Count `version`, which a new one just replaced, with its octets until nobody reads it.
    pub(super) fn retire(&self, (version, octets): (Arc<Zone>, usize)) {
        let gone = self.admission.retire(version, octets, Instant::now());
        self.gone_versions().extend(gone);
    }

    /// Free each large version that was replaced and whose time ended. The caller holds no lock, and
    /// its thread answers no query: the last reference of such a version takes long to free.
    pub(crate) fn free_versions(&self) {
        self.free_versions_by(Instant::now());
    }

    /// [`Self::free_versions`] for each one whose time ended by `now`, and when the time of the next
    /// one ends.
    pub(super) fn free_versions_by(&self, now: Instant) -> Option<Instant> {
        let (ended, next) = self.admission.retired(now);
        let gone = std::mem::take(&mut *self.gone_versions());
        drop((ended, gone));
        next
    }

    fn gone_versions(&self) -> std::sync::MutexGuard<'_, Vec<Arc<Zone>>> {
        self.gone_versions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The time for the signatures of a run.
    pub(super) fn time_of_run(
        &self,
        clock: &SharedClock,
        input: &RunInput,
    ) -> Result<SigningTime, NotRun> {
        let no_time = |why: String| NotRun::NoTime {
            zone: input.source.id().clone(),
            why,
        };
        let wall = system_time(self.wall_now());
        let served = input.served.as_ref();
        let ask = Ask {
            newest_inception: served
                .and_then(|served| Some(served.signature_times(wall)?.newest_inception)),
            since: &[],
        };
        match clock.with_signing_time(ask, |moment| moment.signing) {
            Ok(Ok(at)) => Ok(at),
            Ok(Err(why)) => Err(no_time(why.to_string())),
            Err(_) => Err(no_time(NotRenewed::ClockStopped.to_string())),
        }
    }

    /// The error of a command whose runs gave nothing. The ledger has nothing of the command.
    fn not_run(&self, error: NotRun) -> CommandError {
        match error {
            NotRun::NoPass(why) => why.into(),
            NotRun::NoTime { zone, why } => {
                let why = NotRenewed::File(why);
                self.unsigned(&zone, super::renew::End::Refused(why))
            }
            NotRun::NotMade { zone, error } => self.unsigned(&zone, super::renew::not_made(error)),
            NotRun::NoFile { zone, error } => {
                let why = NotRenewed::File(error.to_string());
                self.unsigned(&zone, super::renew::End::Refused(why))
            }
        }
    }
}

impl From<NoPass> for CommandError {
    fn from(why: NoPass) -> Self {
        match why {
            NoPass::Stopping => Self::Stopping,
            NoPass::Busy | NoPass::Late => Self::Busy,
        }
    }
}

/// What a test does between two parts of a change, on the thread of the change.
#[cfg(test)]
pub(in crate::command) mod hooks {
    use std::cell::{Cell, RefCell};

    #[cfg(debug_assertions)]
    use super::Hands;
    use super::{ConfigManager, Turn, TurnBudget};

    type Run = Box<dyn FnMut(&ConfigManager)>;
    type Look = Box<dyn FnMut(&ConfigManager, &Turn<'_>)>;

    thread_local! {
        static BUDGET: Cell<Option<TurnBudget>> = const { Cell::new(None) };
        static RUN: RefCell<Option<Run>> = const { RefCell::new(None) };
        static LOOK: RefCell<Option<Look>> = const { RefCell::new(None) };
        static TURNS_ENDED: RefCell<Option<Run>> = const { RefCell::new(None) };
        static ENDED: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        static DIGESTS: Cell<usize> = const { Cell::new(0) };
    }

    /// A change of signed zones makes the digest of a whole source under the lock.
    pub(in crate::command::signing) fn digested() {
        DIGESTS.set(DIGESTS.get() + 1);
    }

    /// How many such digests this thread made since the last call.
    #[cfg(debug_assertions)]
    pub(in crate::command::signing) fn take_digests() -> usize {
        DIGESTS.take()
    }

    pub(in crate::command::signing) fn budget() -> Option<TurnBudget> {
        BUDGET.get()
    }

    /// Have `budget` for each turn of this thread.
    #[cfg(debug_assertions)]
    pub(in crate::command::signing) fn set_budget(budget: Option<TurnBudget>) {
        BUDGET.set(budget);
    }

    /// Call `f` right before each run of a command or a renewal, with no lock held.
    #[cfg(debug_assertions)]
    pub(in crate::command::signing) fn before_each_run(f: impl FnMut(&ConfigManager) + 'static) {
        RUN.set(Some(Box::new(f)));
    }

    /// Call `f` right after each change in turns, before its caller hears what became of it.
    #[cfg(debug_assertions)]
    pub(in crate::command::signing) fn after_the_turns(f: impl FnMut(&ConfigManager) + 'static) {
        TURNS_ENDED.set(Some(Box::new(f)));
    }

    /// Call `f` right before a command gets its row, once its look is done, with the lock held.
    #[cfg(debug_assertions)]
    pub(in crate::command::signing) fn after_each_look(
        f: impl FnMut(&ConfigManager, &Turn<'_>) + 'static,
    ) {
        LOOK.set(Some(Box::new(f)));
    }

    /// Call `f` once, right after the write that ends a hold. In a release, the clients do not have its version yet.
    #[cfg(debug_assertions)]
    pub(in crate::command::signing) fn after_the_hold(f: impl FnOnce() + 'static) {
        ENDED.set(Some(Box::new(f)));
    }

    /// Take each hook of this thread away.
    #[cfg(debug_assertions)]
    pub(in crate::command::signing) fn clear() {
        BUDGET.set(None);
        RUN.take();
        LOOK.take();
        TURNS_ENDED.take();
        ENDED.take();
    }

    pub(in crate::command::signing) fn hold_ended() {
        if let Some(f) = ENDED.take() {
            f();
        }
    }

    pub(in crate::command::signing) fn run_begins(manager: &ConfigManager) {
        // A change that the hook makes calls nothing, and it signs under its lock: this thread has the
        // place of the runs.
        if let Some(mut f) = RUN.take() {
            let budget = BUDGET.replace(None);
            f(manager);
            BUDGET.set(budget);
            RUN.set(Some(f));
        }
    }

    pub(in crate::command::signing) fn turns_ended(manager: &ConfigManager) {
        // A change that the hook makes calls nothing.
        if let Some(mut f) = TURNS_ENDED.take() {
            f(manager);
            TURNS_ENDED.set(Some(f));
        }
    }

    pub(in crate::command) fn looked(manager: &ConfigManager, turn: &Turn<'_>) {
        if let Some(mut f) = LOOK.take() {
            f(manager, turn);
            LOOK.set(Some(f));
        }
    }

    #[cfg(debug_assertions)]
    impl Turn<'_> {
        /// Lose each version that the turn found, as a fault of its look does, and the digest of each
        /// source with more than `walked` records.
        pub(in crate::command::signing) fn forgets(&self, walked: usize) {
            **self.hands.borrow_mut() = Hands::nothing_left(walked);
        }
    }
}
/// The bodies of the hooks in a build that is no test.
#[cfg(not(test))]
pub(in crate::command) mod hooks {
    use super::{ConfigManager, Turn, TurnBudget};

    #[inline(always)]
    pub(in crate::command::signing) fn budget() -> Option<TurnBudget> {
        None
    }

    #[inline(always)]
    pub(in crate::command::signing) fn digested() {}

    #[inline(always)]
    pub(in crate::command::signing) fn run_begins(_manager: &ConfigManager) {}

    #[inline(always)]
    pub(in crate::command::signing) fn turns_ended(_manager: &ConfigManager) {}

    #[inline(always)]
    pub(in crate::command::signing) fn hold_ended() {}

    #[inline(always)]
    pub(in crate::command) fn looked(_manager: &ConfigManager, _turn: &Turn<'_>) {}
}
