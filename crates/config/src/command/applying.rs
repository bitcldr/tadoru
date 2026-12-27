//! The lock of the command applier, held, and the try of what this process owes that comes
//! with it.

use tadoru_core::{Again, CommandId};
use zone::ZoneId;

use crate::command::applying::owner::Owner;
use crate::command::journal::book::ZoneBook;
use crate::command::signing::ask::Asks;
use crate::command::signing::generation::ChangeBook;
use crate::command::signing::unsettled::Unsettled;
use crate::command::touched::in_time;
use crate::command::witness::book::WitnessBook;
use crate::command::{CommandError, ConfigManager, Shut, repeat_answer};
use crate::gate::{GateGuard, Turn};

pub(in crate::command) mod owner;

/// The state behind the gate of the applier: what a writer changes, held by aggregate. Only a
/// turn of the held gate reaches it.
#[derive(Default)]
pub(crate) struct Books {
    pub(in crate::command) zones: ZoneBook,
    pub(in crate::command) witness: WitnessBook,
    pub(in crate::command) owner: Owner,
    pub(in crate::command) unsettled: Unsettled,
    pub(in crate::command) changes: ChangeBook,
    pub(in crate::command) asks: Asks,
}

/// What a writer takes the lock of the applier for, which says whether it goes on while a
/// generation that changes signed zones is not at its end ([`Owner`]). Each caller of
/// [`ConfigManager::hold_for`] names one, so a new writer chooses here and passes no gate by
/// silence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Purpose {
    /// It writes nothing. A dry run is one.
    Read,
    /// It changes what this process holds in memory for itself, and no zone, row or file that a
    /// generation writes.
    Memory,
    /// It can only stop a zone.
    Stop,
    /// It writes rows of the ledger or of the audit that no generation waits for.
    Ledger,
    /// It writes a zone, a file or a row. The lock itself refuses it under the bar.
    Write,
    /// It is a command with an id. The lock lets it in, because a repeat gets the answer that the
    /// ledger holds, and [`AfterTry::clear`] or [`Locked::nothing_open`] refuses a new one before its
    /// first write.
    Command,
    /// The recovery and the replay of a start, which run before any other writer.
    Recovery,
}

/// A manager with the turn of its own gate: what a write of a book takes. Only a hold of the gate
/// of that manager makes one ([`Applying::locked`], [`Plain::locked`]), so it never pairs one
/// manager with the books of another. It reads as the manager, so a method of it reaches the rest
/// of the manager as a method of the manager does.
#[derive(Clone, Copy)]
pub(in crate::command) struct Locked<'a> {
    manager: &'a ConfigManager,
    turn: Turn<'a, Books>,
}

/// What a test runs at a step of a writer, with the turn of the gate that the writer holds.
#[cfg(test)]
pub(in crate::command) type TurnHook = Box<dyn FnOnce(Locked<'_>)>;

impl std::ops::Deref for Locked<'_> {
    type Target = ConfigManager;

    fn deref(&self) -> &ConfigManager {
        self.manager
    }
}

impl<'a> Locked<'a> {
    /// The book of the zones of this manager.
    pub(in crate::command) fn zone_book(&self) -> &'a ZoneBook {
        &self.turn.state().zones
    }

    /// The book of the serial witness of this manager.
    pub(in crate::command) fn witness_book(&self) -> &'a WitnessBook {
        &self.turn.state().witness
    }

    /// The owner of a generation of this manager that changes signed zones.
    pub(in crate::command) fn owner(&self) -> &'a Owner {
        &self.turn.state().owner
    }

    /// The signed versions of this manager whose last write has no known end.
    pub(in crate::command) fn unsettled(&self) -> &'a Unsettled {
        &self.turn.state().unsettled
    }

    /// The change of signed zones of this process that is not at its end.
    pub(in crate::command) fn changes(&self) -> &'a ChangeBook {
        &self.turn.state().changes
    }

    /// What the previews of an override showed.
    pub(in crate::command) fn override_asks(&self) -> &'a Asks {
        &self.turn.state().asks
    }

    /// Refuse a new command or generation while one that changes signed zones is not at its end.
    pub(in crate::command) fn nothing_open(&self) -> Result<(), Shut> {
        match self.owner().open() {
            Some(command) => Err(Shut::NotSettled { command }),
            None => Ok(()),
        }
    }
}

/// The gate of the applier, held with no check of whether it is open, for two writes of the start,
/// where no writer runs: the quarantine rows of [`crate::WitnessHandle::open_witness`], and the
/// mode of [`crate::ZonesHandle::start_record_times`] where the store does not open. Unlike
/// [`Applying`], it publishes nothing and drains nothing when it goes.
pub(in crate::command) struct Plain<'a> {
    manager: &'a ConfigManager,
    guard: GateGuard<'a, Books>,
}

impl Plain<'_> {
    /// The manager with the turn of this hold.
    pub(in crate::command) fn locked(&self) -> Locked<'_> {
        Locked {
            manager: self.manager,
            turn: self.guard.turn(),
        }
    }
}

/// The lock of the command applier, held. A check that must run under the lock takes it as its
/// first argument, and only [`ConfigManager::hold_for`] makes one, from the lock of that
/// manager. So the compiler holds the check of the policy under the lock. Review found a test that
/// could not tell a check under the lock from one just before it.
pub(in crate::command) struct Applying<'a> {
    manager: &'a ConfigManager,
    guard: GateGuard<'a, Books>,
}

/// The lock of the applier, held since a try of every result that this process owes.
/// [`ConfigManager::hold_for_tried`] makes it with the lock in one step, so the try comes
/// before any read, and so does [`ConfigManager::hold_applying_tried_for`]. Each generation under
/// it takes a [`Tried`] of its own ([`AfterTry::generation`]): the first is the try that came with
/// the lock, and each later one tries again, so a pass of the watcher that runs two commands tries
/// before each.
pub(in crate::command) struct AfterTry<'a> {
    applying: Applying<'a>,
    /// Whether the try that came with the lock still waits for its generation.
    fresh: bool,
    /// Each zone that a try under this lock stopped, with the reason.
    stopped: Vec<(ZoneId, String)>,
}

/// The try of one generation, under the lock of the manager that it names. Only
/// [`AfterTry::generation`] makes one, and [`ConfigManager::apply_locked`] takes it by value, so
/// one try stands for one generation. It borrows its [`AfterTry`], so no second one is made while
/// it lives.
pub(in crate::command) struct Tried<'t> {
    locked: Locked<'t>,
}

impl<'a> Applying<'a> {
    /// The manager with the turn of this hold.
    pub(in crate::command) fn locked(&self) -> Locked<'_> {
        Locked {
            manager: self.manager,
            turn: self.guard.turn(),
        }
    }

    /// Try every result that this process owes, under this lock: one that settles goes, and one
    /// that stays owed holds its zone through the generation, which goes on and does not wait.
    /// Only a way to take the lock calls it, right after the lock. Nothing is tried while a
    /// generation that changes signed zones is not at its end: the try writes, and each caller
    /// makes a generation, which that one refuses.
    pub(in crate::command) fn tried(self) -> AfterTry<'a> {
        let open = self.locked().owner().open().is_some();
        let stopped = match open {
            true => Vec::new(),
            false => self.locked().try_every_owed(),
        };
        AfterTry {
            applying: self,
            fresh: !open,
            stopped,
        }
    }
}

impl AfterTry<'_> {
    /// The manager with the turn of this lock.
    pub(in crate::command) fn locked(&self) -> Locked<'_> {
        self.applying.locked()
    }

    /// Refuse command `id` before anything of it runs, while a generation that changes signed zones
    /// is not at its end: with the answer that the ledger holds for `id` under `again`, or else as
    /// not settled, with no row and no revision. With no such generation it reads nothing. `asked`
    /// judges the row by the word of the command, so a caller who lost the right gets its refusal and
    /// no answer of before.
    pub(in crate::command) fn clear(
        &self,
        id: &CommandId,
        again: Again,
        asked: impl FnOnce(&state::Recorded) -> Result<(), CommandError>,
    ) -> Result<(), CommandError> {
        let locked = self.locked();
        let Err(shut) = locked.nothing_open() else {
            return Ok(());
        };
        match locked.control.answer_of(id, again)? {
            Some(recorded) => {
                asked(&recorded)?;
                Err(repeat_answer(recorded))
            }
            None => Err(shut.into()),
        }
    }

    /// The try of the next generation under this lock: the try that came with the lock, where no
    /// generation took it yet, or else a try again now. It is refused while a generation that
    /// changes signed zones is not at its end, before the try, which writes. A generation takes a
    /// [`Tried`], so none passes this gate, the later ones of a pass included.
    pub(in crate::command) fn generation(&mut self) -> Result<Tried<'_>, Shut> {
        self.locked().nothing_open()?;
        if !std::mem::replace(&mut self.fresh, false) {
            let stopped = self.applying.locked().try_every_owed();
            self.stopped.extend(stopped);
        }
        Ok(Tried {
            locked: self.applying.locked(),
        })
    }

    /// Each zone that a try under this lock stopped, with the reason, so a writer that would read
    /// it next knows the stop first.
    pub(in crate::command) fn stopped(&self) -> &[(ZoneId, String)] {
        &self.stopped
    }
}

impl<'t> Tried<'t> {
    /// Whether this try was made under the lock of `manager`.
    pub(in crate::command) fn names(&self, manager: &ConfigManager) -> bool {
        std::ptr::eq(self.locked.manager, manager)
    }

    /// The manager with the turn of the lock of this try.
    pub(in crate::command) fn locked(&self) -> Locked<'t> {
        self.locked
    }
}

impl Drop for Applying<'_> {
    /// Publish the view of the zones before the lock goes, so the next reader sees what this
    /// writer left, and no reader sees half of it (`command/view.rs`). A writer that panics
    /// leaves a view whose states do not read, because what it changed is not known, and the next
    /// writer builds the view again.
    ///
    /// The times of the records go into their store first, so the view publishes them with the
    /// changes that made them. A writer that panics stops the times of the
    /// process, because it can have committed a change that it did not queue.
    fn drop(&mut self) {
        let locked = self.locked();
        // A change of keys that a start could not read is in the store alone.
        let is_open = locked.owner().open().is_some()
            || locked.unsettled().owes()
            || !locked.keys_open().is_empty();
        locked.renewal_marks.set_open(is_open);
        if locked.serves_a_set()
            && let Some(live) = &locked.live
        {
            let zones = live.snapshot().zones.clone();
            let is_there = |id: &zone::ZoneId| zones.iter().any(|zone| zone.id() == id);
            locked.renewal_marks.keep(is_there);
        }
        if std::thread::panicking() {
            locked.times_after_panic();
            locked.lose_view();
        } else {
            locked.times_drain();
            locked.publish_view();
        }
    }
}

impl ConfigManager {
    /// Take the lock of the command applier for `purpose`, as every writer does, as the proof of
    /// [`Applying`].
    /// The one way to take it, so every writer meets the gate: where [`ConfigManager::close`]
    /// closed the applier, or has begun to, the lock is let go at once and the writer refuses
    /// before it reads or writes anything. The flag is read with the lock held, so a close that
    /// began while this waited is seen. A [`Purpose::Write`] is refused the same way while a
    /// generation bars every other writer. A writer and a command first try once what a generation
    /// of this process left, so the first one after a fault that passed goes on.
    pub(in crate::command) fn hold_for(&self, purpose: Purpose) -> Result<Applying<'_>, Shut> {
        self.hold_by(self.applier.lock(), purpose)
    }

    /// [`ConfigManager::hold_for`] with the lock in `guard`, for a caller whose wait for it can end.
    pub(in crate::command) fn hold_by<'a>(
        &'a self,
        guard: GateGuard<'a, Books>,
        purpose: Purpose,
    ) -> Result<Applying<'a>, Shut> {
        if !guard.is_open() || self.closing.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Shut::Stopping);
        }
        let applying = Applying {
            manager: self,
            guard,
        };
        if matches!(purpose, Purpose::Write | Purpose::Command) {
            let locked = applying.locked();
            locked.retry_own();
            if purpose == Purpose::Write
                && let Some(command) = locked.owner().bar()
            {
                return Err(Shut::NotSettled { command });
            }
        }
        Ok(applying)
    }

    /// [`ConfigManager::hold_for`] with [`Purpose::Write`], for a write that goes on in a stop.
    /// `None` where the applier is closed or closes, and no change of signed zones bars the write.
    /// The bar is asked first, under the same lock. After `None`, no such change can open: a closed
    /// applier starts no generation.
    pub(in crate::command) fn hold_for_stage(&self) -> Result<Option<Applying<'_>>, Shut> {
        let guard = self.applier.lock();
        if let Some(command) = guard.turn().state().owner.bar() {
            return Err(Shut::NotSettled { command });
        }
        let open = guard.is_open() && !self.closing.load(std::sync::atomic::Ordering::SeqCst);
        Ok(open.then_some(Applying {
            manager: self,
            guard,
        }))
    }

    /// Take the lock of the command applier for `purpose` and try every result that this process
    /// owes, in one step, as every generation does first.
    pub(in crate::command) fn hold_for_tried(
        &self,
        purpose: Purpose,
    ) -> Result<AfterTry<'_>, Shut> {
        Ok(self.hold_for(purpose)?.tried())
    }

    /// The lock of the applier for a test, which no gate refuses but the one of a stop.
    #[cfg(test)]
    pub(in crate::command) fn hold_applying(&self) -> Result<Applying<'_>, Shut> {
        self.hold_for(Purpose::Memory)
    }

    /// [`ConfigManager::hold_applying`], with the try of what this process owes.
    #[cfg(test)]
    pub(in crate::command) fn hold_applying_tried(&self) -> Result<AfterTry<'_>, Shut> {
        self.hold_for_tried(Purpose::Memory)
    }

    /// [`ConfigManager::hold_for`] for a change on the word `authority`, whose rights can have got
    /// too old in the wait for the lock ([`crate::RIGHTS_LAST`]). `repeat` is the id of the change where
    /// an earlier try can have left a row of it. A repeat that such a row answers goes on to that answer,
    /// because it changes nothing, and to be told that nothing changed would be wrong.
    pub(in crate::command) fn hold_applying_by(
        &self,
        purpose: Purpose,
        authority: &tadoru_core::rights::Authority,
        repeat: Option<(&CommandId, Again)>,
    ) -> Result<Applying<'_>, CommandError> {
        self.hold_with(self.applier.lock(), purpose, authority, repeat)
    }

    /// [`ConfigManager::hold_applying_by`] with the lock in `guard`.
    fn hold_with<'a>(
        &'a self,
        guard: GateGuard<'a, Books>,
        purpose: Purpose,
        authority: &tadoru_core::rights::Authority,
        repeat: Option<(&CommandId, Again)>,
    ) -> Result<Applying<'a>, CommandError> {
        let applying = self.hold_by(guard, purpose)?;
        let Err(late) = in_time(authority) else {
            return Ok(applying);
        };
        match repeat {
            Some((id, again)) if self.control.answer_of(id, again)?.is_some() => Ok(applying),
            _ => Err(late),
        }
    }

    /// [`ConfigManager::hold_for_tried`] for `command`: its word is asked for what the names in its
    /// payload touch, right after the lock and before anything is tried. A refusal of the second step
    /// of that check comes after the try. What the try writes then is the result of an earlier
    /// command, which every writer settles, and nothing of the refused one. Then it is refused as
    /// [`AfterTry::clear`] says, and an answer of before goes out only on a word that allows what the
    /// first try did.
    ///
    /// `guard` is the lock, which one turn of a command waited for.
    pub(in crate::command) fn hold_asked_with<'a>(
        &'a self,
        guard: GateGuard<'a, Books>,
        command: &crate::command::Command,
        again: Again,
    ) -> Result<AfterTry<'a>, CommandError> {
        let repeat = Some((&command.id, again));
        let applying = self.hold_with(guard, Purpose::Command, &command.authority, repeat)?;
        self.ask_names(command)?;
        let tried = applying.tried();
        tried.clear(&command.id, again, |row| {
            let rollback = crate::command::is_rollback(&command.payload);
            self.ask_stored(&command.authority, row, rollback)
        })?;
        Ok(tried)
    }

    /// [`ConfigManager::hold_for_tried`] for a change of the state of zone `id` on the word of `by`,
    /// which is asked right after the lock. `repeat` is as in [`ConfigManager::hold_applying_by`].
    pub(in crate::command) fn hold_applying_asked_for(
        &self,
        by: &crate::command::By,
        id: &ZoneId,
        purpose: Purpose,
        repeat: Option<&CommandId>,
    ) -> Result<AfterTry<'_>, CommandError> {
        self.hold_asked_for_with(self.applier.lock(), by, id, purpose, repeat)
    }

    /// [`ConfigManager::hold_applying_asked_for`] with the lock in `guard`.
    pub(in crate::command) fn hold_asked_for_with<'a>(
        &'a self,
        guard: GateGuard<'a, Books>,
        by: &crate::command::By,
        id: &ZoneId,
        purpose: Purpose,
        repeat: Option<&CommandId>,
    ) -> Result<AfterTry<'a>, CommandError> {
        let repeat = repeat.map(|id| (id, Again::Never));
        let applying = self.hold_with(guard, purpose, &by.1, repeat)?;
        self.ask_zone_held(by, id)?;
        Ok(applying.tried())
    }

    /// [`ConfigManager::hold_for_tried`] for the checkpoint with the server stopped. Right
    /// after the lock, and before anything is tried, it refuses a manager whose pointer `live` now
    /// serves a server ([`ConfigManager::serving_refusal`]): a writer can publish while the
    /// checkpoint waits for the lock. Then zone `id` is refused where it owes a result, so that
    /// checkpoint calls no settlement for it. Both read the pointer and the map of what is owed and
    /// nothing else, and the try follows. A manager that the command line opened owes no result of
    /// its own, so the try finds only rows that a start left, and it holds them with no call of the
    /// ledger.
    pub(in crate::command) fn hold_applying_tried_for(
        &self,
        id: &ZoneId,
        live: &settings::live::Live,
    ) -> Result<AfterTry<'_>, CommandError> {
        let applying = self.hold_for(Purpose::Write)?;
        if let Some(refused) = self.serving_refusal(live) {
            return Err(refused);
        }
        self.owed_refusal(id)?;
        Ok(applying.tried())
    }

    /// End each run that signs outside the lock, and each wait for one. No later one begins. A stop of
    /// the server calls it before it waits for its tasks, so none of them waits for a large zone. A
    /// change that needs no such run goes on. A second call changes nothing.
    pub fn stop_runs(&self) {
        self.admission.stop();
        // A caller that waits for its next turn hears it now.
        self.applier.wake();
    }

    /// Close the command applier, for a stop of the server.
    ///
    /// It says so first, and then takes the lock of the applier, so it returns only once the
    /// writer that holds the lock has finished: a command, an update, a checkpoint or a pass of
    /// the watcher. Every writer that gets the lock after the close began, including the ones that
    /// waited for it before the close, refuses with [`CommandError::Stopping`] before it reads or
    /// writes anything. After it returns, nothing writes the configuration, a journal or the
    /// ledger, and nothing publishes `Live`. A second close changes nothing, and nothing opens the
    /// gate again.
    pub fn close(&self) {
        self.closing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.stop_runs();
        self.applier.lock().close();
    }

    /// Take the gate of the applier with no check of whether it is open, for two writes of the start:
    /// the quarantine rows of [`crate::WitnessHandle::open_witness`], and the mode of
    /// [`crate::ZonesHandle::start_record_times`] where the store does not open. No writer runs
    /// then, so it never waits. A thread that holds a gate already panics here, in a build with
    /// debug assertions, where it would wait for itself for ever.
    pub(in crate::command) fn hold_plain(&self) -> Plain<'_> {
        assert_eq!(
            crate::gate::held_on_this_thread(),
            0,
            "this thread holds a gate already"
        );
        Plain {
            manager: self,
            guard: self.applier.lock(),
        }
    }

    /// Run `f` with the turn of the gate of this manager, for a test that reads or sets a book. It
    /// checks nothing of open or closed, and publishes nothing and drains nothing. A thread that
    /// holds a gate already panics here, in a build with debug assertions, where it would wait for
    /// itself for ever.
    #[cfg(test)]
    pub(in crate::command) fn locked_for_tests<R>(&self, f: impl FnOnce(Locked<'_>) -> R) -> R {
        let plain = self.hold_plain();
        f(plain.locked())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
