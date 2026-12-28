//! The owner of a change of signed zones at a start, and the end of such a change: its result in
//! the ledger, then what it leaves, then its record in the store.
//!
//! The order is the order of what a cut can leave. The result is proven before the ledger names it,
//! the files go before the record that says whose they are, and each step can run twice.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use signer::KeyFileId;
use state::{
    DecisionHead, DecisionKind, DecisionResult, KeysRow, MAX_TEXT, SignedFact, SigningDecision,
    StoreError, StoredTarget, TargetRow, TargetState,
};
use tadoru_core::{CommandId, CommandState, Revision, UnixSeconds};
use zone::ZoneId;
use zone::signed_file::{Change, Header};

use super::debt::{ENDED, sentence_of};
use super::end::{self, Prepared};
use super::guard::{Protected, STOP_OWED, STOP_UNSIGNED, meta_of};
use super::keys::{KeyWork, Stage};
use super::next_keys::{self, Ended, NextFile};
use super::retired_keys;
use super::start::{STOP_FILES, names};
use super::walk::{self, Waits};
use crate::command::applying::Purpose;
use crate::command::applying::owner::State;
use crate::command::journal::updates::{GenerationReplay, THAW_NOT_APPENDED};
use crate::command::witness::{CatalogMove, GenerationGate, apex_key, apex_shown};
use crate::command::{CommandError, ConfigManager, Flipped, Locked};
use crate::generation::{FileSet, manifest_of};

/// Why a row of a command that no decision and no generation followed is `failed`.
const NOT_STAGED: &str = "the server stopped before this was staged";

/// Why a staged row that changes a signed zone, and that no decision followed, is `failed`.
const NOT_DECIDED: &str = "the server stopped before this was decided";

impl ConfigManager {
    /// Try each last write that a change of signed zones left, for a pass of the watcher that waits
    /// for it. An applier that closes tries nothing: the next start does.
    pub(crate) fn settle_signing(&self, now: UnixSeconds) {
        if let Ok(applying) = self.hold_for(Purpose::Ledger) {
            applying.locked().retry_signing(now);
        }
    }
}

impl Locked<'_> {
    /// Go on with each change of signed zones that the store still holds, before a start finishes
    /// anything else: the open one, then each one whose end has a step left. What does not end stays
    /// with the owner, and the rest of the start leaves every staged generation as it is.
    ///
    /// It first deletes what a cut proof of a file system left. A store with no decision is then one
    /// look at a list in memory.
    ///
    /// # Errors
    ///
    /// The read of the store that failed after a write that can be on the disk. What this process
    /// holds can then lack a hold or a row, so the start must publish nothing from it.
    pub(in crate::command) fn signing_at_start(
        &self,
        now: UnixSeconds,
    ) -> Result<(), CommandError> {
        self.remove_probes();
        let Some(protected) = self.protected_names() else {
            return Ok(());
        };
        let mut decisions: Vec<&DecisionHead> = protected.decisions().iter().collect();
        // A change of keys comes last: it keeps its own zone alone, and it waits for the end of each
        // open generation.
        decisions.sort_by_key(|head| (head.kind == DecisionKind::Keys, head.end.is_some()));
        for head in decisions {
            if head.kind == DecisionKind::Keys {
                self.keys_at_start(&head.command, now);
                continue;
            }
            let is_receipt = head.kind == DecisionKind::Leave || head.end.is_some();
            if !matches!(head.kind, DecisionKind::Generation { .. }) && is_receipt {
                // The receipt of an override. Its audit row gets its end after the publication, and
                // an end of signing by it can have the cleanup alone left.
                continue;
            }
            let command = &head.command;
            if head.end.is_some() && self.is_told_and_kept(command) {
                self.renewal_marks.set_told(command);
                // It says which key file is the one of an ended signing, and it holds no other change.
                continue;
            }
            if !matches!(head.kind, DecisionKind::Generation { .. }) {
                self.owner().put(command, Some(State::OtherKind));
                tracing::error!(
                    %command,
                    "this build does not carry out an open change of signed zones of this kind, so \
                     no other change is taken. A build that knows the kind ends it at its start"
                );
                continue;
            }
            let ended = match head.end {
                Some(_) => Ok(()),
                None => {
                    self.owner().put(command, Some(State::Walking));
                    self.walk_of_a_start(command, now)
                }
            };
            // A name whose signing ended serves nothing until the end is proven, which can come later.
            self.withholds_ends_of(command, now)
                .or_else(|error| self.withholds_unread(command, error))?;
            if let Err(Waits(problem)) = ended {
                tracing::error!(
                    %command,
                    problem,
                    "a change of signed zones did not end, so no other change is taken. A later pass \
                     over the configuration root tries it again, and so does the next start"
                );
                continue;
            }
            // Nothing is published yet, so nothing that a client sees is behind the rows.
            self.owner().put(command, Some(State::Publishing));
            self.signing_ended(command, now);
        }
        if let Err(Waits(problem)) = self.drop_orphans(now) {
            tracing::warn!(
                problem,
                "the prepared signed versions of changes that were not decided were not all looked \
                 at, and the next start looks again"
            );
        }
        self.prove_overrides(now)?;
        // Each receipt is durable now, so no outcome of this start or of a later one needs the old
        // files, also where the serve gate stops the zone. Only a running server publishes first, because
        // its clients can still have the version of before.
        self.pay_debts(now);
        self.reads_what_it_wrote()?;
        if let (Some(facts), Some(open)) = (self.protected_names(), &self.key_files) {
            // First, because a key file that has its place again lets a prepared one go.
            let name_of = |id: &ZoneId| self.said_name(id).map(|said| said.apex);
            if retired_keys::settle(open, &facts, name_of) {
                self.renewal_marks.key_file_changed();
            }
            next_keys::sweep(open, &facts);
        }
        Ok(())
    }

    /// Go on with the change of keys `command` that the last run left. What does not end keeps its own
    /// zone alone, and a later try goes on. While a generation is open, the change is only noted.
    ///
    /// Where the row of the zone moved, the zone owes its version to the clients until the start
    /// serves it.
    fn keys_at_start(&self, command: &CommandId, now: UnixSeconds) {
        let left = match self.decision_of(command) {
            Ok(Some(decision)) => KeyWork::left(&decision),
            Ok(None) => return,
            Err(error) => {
                tracing::error!(
                    %command,
                    %error,
                    "a change of the keys of a zone did not read, so its zone takes no other change \
                     until a later try reads it"
                );
                return;
            }
        };
        let Some((zone, work)) = left else {
            tracing::error!(%command, "a change of the keys of a zone names no zone");
            return;
        };
        if let Some(open) = self.owner().bar() {
            self.owe(&zone, work.at(Stage::Walking));
            tracing::warn!(
                %command,
                %open,
                "a change of the keys of a zone waits for the end of an open change of signed zones"
            );
            return;
        }
        let walked = self.walk_keys(command, work.grounds, now);
        let ended = match walked.and_then(|()| self.has_moved(command, now)) {
            Ok(has_moved) => {
                let ended = self.finish_keys(command, now);
                match (has_moved, &ended) {
                    (true, Ok(())) => self.owe(&zone, work.moved().at(Stage::Serving)),
                    // The delete of the decision can stand all the same, so the entry keeps the fact.
                    (true, Err(_)) => self.owe(&zone, work.moved().at(Stage::Publishing)),
                    (false, Ok(())) => {}
                    (false, Err(_)) => self.owe(&zone, work.at(Stage::Publishing)),
                }
                ended
            }
            Err(waits) => {
                self.owe(&zone, work.at(Stage::Walking));
                Err(waits)
            }
        };
        if let Err(Waits(problem)) = ended {
            tracing::error!(
                %command,
                problem,
                "a change of the keys of a zone did not end, so its zone takes no other change until \
                 a later try ends it"
            );
        }
    }

    /// Take up each change of keys that the store holds and that no zone owes here. Only a start that
    /// could not read it leaves one.
    pub(super) fn adopt_keys(&self) {
        for command in self.keys_open() {
            if self.unsettled().has_keys(&command) {
                continue;
            }
            match self.decision_of(&command) {
                Ok(decision) => {
                    let left = decision.as_ref().and_then(KeyWork::left);
                    if let Some((zone, work)) = left
                        && self.unsettled().of(&zone).is_none()
                    {
                        self.owe(&zone, work.at(Stage::Walking));
                    }
                }
                Err(error) => tracing::warn!(
                    %command,
                    %error,
                    "a change of the keys of a zone did not read, and a later try reads it again"
                ),
            }
        }
    }

    /// Delete the files that a cut proof of the file system left in the directory of a zone, also of
    /// one that is not signed: a proof runs before the zone has a key. They are empty and nothing
    /// reads them, so a failure is a line of the log and stops nothing.
    fn remove_probes(&self) {
        match zone_store::signed_zones::remove_probes(&self.roots.state.path) {
            Ok(failed) => {
                for (zone, error) in failed {
                    tracing::warn!(
                        zone = zone.as_str(),
                        error = error.to_string(),
                        "the files that a proof of the file system left stay, and the next start \
                         tries again"
                    );
                }
            }
            Err(error) => tracing::warn!(
                error = error.to_string(),
                "the zones were not looked at for the files that a proof of the file system left"
            ),
        }
    }

    /// Walk the change `command` that an earlier run decided, to its end.
    fn walk_of_a_start(&self, command: &CommandId, now: UnixSeconds) -> Result<(), Waits> {
        self.walk(command, now)?;
        self.log_catalogs(command);
        Ok(())
    }

    /// Log each catalog zone whose row the change `command` of an earlier run moved, once a walk ended
    /// it. A change logs its moves only at its end, so one that was open at a start logged none yet,
    /// also where an earlier run moved the row.
    fn log_catalogs(&self, command: &CommandId) {
        let Ok(Some(decision)) = self.decision_of(command) else {
            return;
        };
        let DecisionKind::Generation { revision, .. } = decision.head.kind else {
            return;
        };
        for StoredTarget { target, state, .. } in &decision.targets {
            let (TargetRow::Unsigned(row), Some(base)) = (target.row, target.base) else {
                continue;
            };
            let Ok((id, apex)) = walk::zone_of(target) else {
                continue;
            };
            if *state != TargetState::Done {
                continue;
            }
            let text = self.running_text(Revision::new(revision), &meta_of(&id));
            if text.is_some_and(|text| settings::zones::says_catalog(&text)) {
                CatalogMove::made(id, apex.to_string(), (base.serial, row.serial)).log();
            }
        }
    }

    /// Delete each prepared version of a change that a crash left before its decision. Its zone can be
    /// in no generation that ran. The change of an owner keeps its files, and so does a version that a
    /// row names. A file that does not read stops nothing: the next start looks at it again.
    fn drop_orphans(&self, now: UnixSeconds) -> Result<(), Waits> {
        let look = end::prepared_decisions(&self.roots.state.path)?;
        for (id, problem) in &look.unread {
            tracing::warn!(
                zone = id.as_str(),
                problem = problem.to_string(),
                "the prepared signed version of a zone does not read, and the next start looks again"
            );
        }
        let found = look.prepared.into_iter();
        let found = found.map(|(id, header)| (id, Some(header))).collect();
        self.drop_prepared(found, None, now)
    }

    /// Delete each version of `found` whose change made no decision, and sync the directory of each
    /// zone. `own` is the change that is written off, or `None` for the look of a start. A zone with no
    /// header has no file of `own` any more, and its directory syncs all the same.
    ///
    /// The version of a change with an owner, a decision or a row that names it stays. One zone that
    /// fails leaves the others to go.
    ///
    /// # Errors
    ///
    /// The proof that failed, and then nothing went. Or the last zone whose file or directory can still
    /// have the version, so the caller asks again.
    pub(super) fn drop_prepared(
        &self,
        found: Vec<(ZoneId, Option<Header>)>,
        own: Option<&CommandId>,
        now: UnixSeconds,
    ) -> Result<(), Waits> {
        let headers = found.iter().filter_map(|(_, header)| header.as_ref());
        let apexes: Vec<Vec<u8>> = headers.map(|header| apex_key(header.apex())).collect();
        if !apexes.is_empty() {
            let facts = self.protected_names();
            if !facts.is_some_and(|facts| facts.knows_each_name()) {
                return Err(Waits(String::from(
                    "nothing says which changes of signed zones were decided",
                )));
            }
            // It writes a page for each apex. So after it a power cut brings back no decision that the
            // reads below do not find.
            let active = self.generations.current()?;
            self.on_store(active, |store, basis| store.prove_rows(&apexes, basis, now))?;
        }
        let held = self.owner().held();
        let is_owned =
            |made: &CommandId| own != Some(made) && held.iter().any(|(command, _)| command == made);
        let mut left = None;
        for (id, header) in found {
            let made = match &header {
                Some(header) => made_by(header),
                None => own.cloned(),
            };
            let Some(made) = made else {
                continue;
            };
            if let Some(header) = &header {
                let key = apex_key(header.apex());
                let is_named = self
                    .witness_lock()
                    .as_ref()
                    .is_some_and(|held| names(held.row_at(&key), header));
                if is_named || is_owned(&made) || self.decision_of(&made)?.is_some() {
                    if own.is_some() {
                        return Err(Waits(format!("the version of zone {id} was decided")));
                    }
                    continue;
                }
            }
            self.changes().unlinks(&id, &made);
            match end::discard_own(&self.roots.state.path, &id, &made) {
                Ok(end) => {
                    self.changes().is_synced(&id, &made);
                    match end {
                        Prepared::Gone if header.is_some() => tracing::info!(
                            zone = id.as_str(),
                            command = made.as_str(),
                            "deleted the prepared signed version of a change that was not decided"
                        ),
                        Prepared::Gone => {}
                        Prepared::Stays(why) => tracing::warn!(
                            zone = id.as_str(),
                            why,
                            "a prepared signed version stays"
                        ),
                    }
                }
                Err(error) => {
                    let problem = format!("zone {id}: {error}");
                    tracing::warn!(
                        zone = id.as_str(),
                        problem,
                        "a prepared signed version did not go for certain"
                    );
                    left = Some(problem);
                }
            }
        }
        left.map_or(Ok(()), |problem| Err(Waits(problem)))
    }

    /// The zones that can have a prepared version of `command`, each with its header where the file is
    /// there. `zones` are the ones that this process made, or `None` for a change of an earlier run,
    /// which says its zones only by its files and by its generation `revision`.
    ///
    /// # Errors
    ///
    /// A version that can be of `command` and did not read.
    pub(super) fn versions_of(
        &self,
        command: &CommandId,
        zones: Option<Vec<ZoneId>>,
        revision: Option<Revision>,
    ) -> Result<Vec<(ZoneId, Option<Header>)>, Waits> {
        let root = &self.roots.state.path;
        if let Some(zones) = zones {
            let mut found = Vec::new();
            for id in zones {
                match end::next_header(root, &id) {
                    Ok(header) => {
                        let header = header.filter(|one| made_by(one).as_ref() == Some(command));
                        found.push((id, header));
                    }
                    Err(error) if end::can_read_later(&error) => {
                        return Err(Waits(format!("zone {id}: {error}")));
                    }
                    // The delete says why such a file stays.
                    Err(_) => found.push((id, None)),
                }
            }
            return Ok(found);
        }
        let unsynced = self.changes().unsynced_of(command);
        let look = end::prepared_decisions(root)?;
        for (id, problem) in &look.unread {
            if unsynced.contains(id) || self.can_have_signed(id, revision) {
                return Err(Waits(format!("zone {id}: {problem}")));
            }
        }
        let own = |(_, header): &(ZoneId, Header)| made_by(header).as_ref() == Some(command);
        let mut found: Vec<_> = look
            .prepared
            .into_iter()
            .filter(own)
            .map(|(id, header)| (id, Some(header)))
            .collect();
        for id in unsynced {
            if !found.iter().any(|(zone, _)| *zone == id) {
                found.push((id, None));
            }
        }
        Ok(found)
    }

    /// Whether the change of generation `revision`, which never ran, can have made a version of the
    /// zone `id`: the generation signs the zone, and it changes a file of the zone or `server.toml`. A
    /// generation that is gone went after each version of it, and one that does not read says yes.
    fn can_have_signed(&self, id: &ZoneId, revision: Option<Revision>) -> bool {
        let Some(revision) = revision else {
            return false;
        };
        if matches!(self.generations.directory(revision).try_exists(), Ok(false)) {
            return false;
        }
        let Ok(files) = self.generations.files(revision) else {
            return true;
        };
        let meta = meta_of(id);
        let text = files
            .get(&meta)
            .map(|(bytes, _)| std::str::from_utf8(bytes));
        let signs = text.and_then(Result::ok).is_some_and(|text| {
            settings::zones::signing_in(text, &meta)
                .is_ok_and(|declared| declared.policy.is_some() && declared.enabled)
        });
        if !signs {
            return false;
        }
        let Ok(Some(Ok(before))) = self
            .generations
            .current()
            .map(|current| current.map(|current| self.generations.files(current)))
        else {
            return true;
        };
        let zone = meta.parent().unwrap_or(Path::new(crate::ZONES_DIR));
        let server = Path::new("server.toml");
        let digests = |files: &FileSet| [digests_below(files, zone), digests_below(files, server)];
        digests(&files) != digests(&before)
    }

    /// Delete the prepared key file of each zone of the ended change `decision` that has another key
    /// file after it. Where the change was made, the rename took that file, so none is there. A file
    /// that stays keeps the keys of its own zone from a change and stops nothing else.
    ///
    /// Each zone has its turn, and then the first step that failed is the answer. Only the decision
    /// has the pair of key files that lets the file of a held name go, so it stays until each step
    /// worked. An end of signing brings no key file, so it is none of these. The clean-up of that end looks
    /// at the file beside its key, which stays where no record names it.
    pub(super) fn drop_next_keys(&self, decision: &SigningDecision) -> Result<(), Waits> {
        let changes = |StoredTarget { target, .. }: &&StoredTarget| {
            target.key_before != target.key_after && target.fact != SignedFact::End
        };
        let mut changed = decision.targets.iter().filter(changes).peekable();
        if changed.peek().is_none() {
            return Ok(());
        }
        let (Some(facts), Some(open)) = (self.protected_names(), &self.key_files) else {
            return Ok(());
        };
        let files = match open() {
            Ok(files) => files,
            Err(fault) if next_keys::is_temporary(fault) => {
                return Err(Waits(format!("the key files did not open: {fault}")));
            }
            // It stays so until a person acts, and that must not hold each other generation. The pair of
            // this change is lost then, so the file of a held name stays.
            Err(fault) => {
                tracing::warn!(
                    %fault,
                    "the prepared key files of an ended change were not looked at. If a change of the \
                     keys of a zone says later that a prepared key file is there, stop the server and \
                     move keys.toml.next of that zone out of the state directory. Keep it"
                );
                return Ok(());
            }
        };
        let mut failed = None;
        for StoredTarget { target, .. } in changed {
            let Ok(id) = ZoneId::new(target.zone_or_empty()) else {
                continue;
            };
            let ended = Ended {
                from: target.key_before.map(KeyFileId::from_octets),
                to: target.key_after.map(KeyFileId::from_octets),
            };
            match next_keys::drop_next(&*files, &facts, &id, Some(ended)) {
                Ok(NextFile::Gone) => {}
                Err(fault) => {
                    failed.get_or_insert_with(|| {
                        format!("zone {id}: its prepared key file was not settled: {fault}")
                    });
                }
                stays => next_keys::say(&id, stays),
            }
        }
        failed.map_or(Ok(()), |problem| Err(Waits(problem)))
    }

    pub(super) fn protected_names(&self) -> Option<Arc<Protected>> {
        self.witness_lock().as_ref().map(|held| held.protected())
    }

    /// Read the store once more where no read worked after the last write of a change.
    fn reads_what_it_wrote(&self) -> Result<(), CommandError> {
        let mut held = self.witness_lock();
        match held.as_mut().filter(|held| held.is_behind()) {
            Some(held) => held.reload().map_err(|error| {
                CommandError::Storage(StoreError::Failed {
                    operation: "reading the serial witness again after a write of a change of \
                                signed zones",
                    problem: format!("{error}. Nothing is served. Fix the cause and start again"),
                })
            }),
            None => Ok(()),
        }
    }

    /// Try again each step that a change of signed zones left.
    pub(super) fn retry_signing(&self, now: UnixSeconds) {
        for (command, state) in self.owner().held() {
            self.retry_one(&command, state, now);
        }
        self.retry_leaves(now);
        self.pay_debts(now);
        self.retry_unproven(now);
    }

    /// Try again the step that `command` left in `state`. A change that this process decided goes on
    /// from its state, and one that a start left goes to [`Self::end_of_a_start`]. The set that a start
    /// published came from the rows of the change, so an end that was not proven then needs its proof
    /// alone.
    pub(super) fn retry_one(&self, command: &CommandId, state: State, now: UnixSeconds) {
        if self.retry_change(command, state, now) || self.end_of_a_start(command, state, now) {
            return;
        }
        match state {
            State::Publishing | State::Result => self.signing_ended(command, now),
            State::Dropping => {
                if self.write_off(command, now) {
                    self.end_undecided_override(command, now);
                }
            }
            State::Deciding | State::Walking | State::OtherKind => {}
        }
    }

    /// Go on with the change `command` that a start left open, and then give the clients what it left.
    /// This process has no set of it, so the running revision is judged and published once more, as a
    /// start does. No other writer comes in between: the caller holds the lock, and the owner keeps the
    /// bar until the publication is done. Whether the change is one of a start that published.
    fn end_of_a_start(&self, command: &CommandId, state: State, now: UnixSeconds) -> bool {
        // Before the first publication the start goes on by itself.
        if !self.serves_a_set() || self.changes().is_own(command) {
            return false;
        }
        let walked = match state {
            State::Walking => self.walk_of_a_start(command, now),
            State::Publishing | State::Result => Ok(()),
            State::Deciding | State::OtherKind | State::Dropping => return false,
        };
        // The proof below lets these names go, and the clients get them only with the next publication.
        let withheld = self.withheld_for(command);
        let ended = walked.and_then(|()| {
            // The pointer can stand on another revision now than the one that serves.
            self.owner().put(command, Some(State::Publishing));
            self.finish_ended(command, now)
        });
        let served = ended.and_then(|()| {
            // An earlier try can have proven the end and then failed to publish. Its record is gone, so
            // nothing else lets the names go.
            if let Some(held) = self.witness_lock().as_mut() {
                held.set_proven(command);
            }
            self.owner().put(command, Some(State::Publishing));
            Ok(self.serve_again(now)?)
        });
        match served {
            Ok(()) => {
                self.owner().put(command, None);
                self.pay_debts(now);
                tracing::info!(
                    command = command.as_str(),
                    "a change of signed zones that the start could not end is at its end, and each \
                     change is taken again"
                );
            }
            Err(Waits(problem)) => {
                let owner = self.owner();
                let is_told = owner.held().contains(&(command.clone(), State::Result));
                match state {
                    State::Result => owner.put(command, Some(State::Result)),
                    // The clients can be behind, so the bar stays.
                    _ if is_told => owner.put(command, Some(State::Publishing)),
                    _ => {}
                }
                tracing::error!(
                    command = command.as_str(),
                    problem,
                    "a change of signed zones that the start left is not at its end, so no other \
                     change is taken. A later pass over the configuration root tries it again"
                );
                self.serve_what_is_proven(command, withheld, now);
            }
        }
        true
    }

    /// Judge the ends of the change `command` once more, whose last step waits, and give the clients each
    /// name of `withheld` whose end is proven by now. These are the names that waited for the change before
    /// this try of it. Another zone of the change can wait for a person.
    fn serve_what_is_proven(&self, command: &CommandId, withheld: Vec<Vec<u8>>, now: UnixSeconds) {
        let served = self.withholds_ends_of(command, now).and_then(|()| {
            if withheld.is_empty() || !self.withheld_for(command).is_empty() {
                return Ok(());
            }
            self.serve_again(now).inspect_err(|_| {
                // The clients do not have the names yet, so the next try finds them here.
                if let Some(held) = self.witness_lock().as_mut() {
                    held.set_unproven(command, withheld);
                }
            })
        });
        if let Err(Waits(problem)) = served.map_err(Waits::from) {
            tracing::error!(
                command = command.as_str(),
                problem,
                "a name whose signing ended is not served yet. A later pass tries it again"
            );
        }
    }

    /// Publish the running revision once more, where the clients have another one or where the start
    /// stopped a zone for its signed files. Each version comes from the disk by the rule of the start.
    fn serve_again(&self, now: UnixSeconds) -> Result<(), CommandError> {
        let Some(live) = &self.live else {
            return Ok(());
        };
        let Some(revision) = self.verified_current()? else {
            return Ok(());
        };
        // The second one is of a thaw whose frame came with the end of the change. The last two are of
        // a zone whose signing the change ended.
        let of_files = [STOP_FILES, THAW_NOT_APPENDED, STOP_OWED, STOP_UNSIGNED];
        let is_of_files = |reason: &str| of_files.iter().any(|stop| reason.starts_with(stop));
        let served = live.snapshot();
        // The set can also withhold a name for the change alone, and no zone of the set says that.
        let is_let_go = |facts: Arc<Protected>| {
            (served.zones.withheld()).any(|(name, _)| !facts.protects(name))
        };
        let is_behind = served.revision != revision
            || self.protected_names().is_some_and(is_let_go)
            || (served.zones.iter()).any(|zone| zone.explicit_stop().is_some_and(is_of_files));
        drop(served);
        if !is_behind {
            return Ok(());
        }
        let Some(generation) = self.recorded_generation(revision)? else {
            return Err(CommandError::Storage(StoreError::Failed {
                operation: "publishing the running revision again",
                problem: format!("the ledger has no record of revision {revision}"),
            }));
        };
        let unserved = self.snapshot_of(revision)?;
        self.replay_and_publish(unserved, true, |locked, snapshot| {
            // Each of these zones is judged again in `snapshot`, which has the new stops.
            locked.zone_book().lift_stops(is_of_files);
            let flipped = Flipped {
                generation,
                snapshot,
                replay: GenerationReplay::default(),
                gate: GenerationGate::default(),
                moved_serials: Vec::new(),
                // The replay gave the set its lists.
                compared: None,
                fresh: Vec::new(),
            };
            locked.serve_generation(flipped, None, now.value());
            Ok::<(), CommandError>(())
        })?;
        Ok(())
    }

    /// Finish the ended change `command`, and let the owner go once the last step is durable.
    pub(super) fn signing_ended(&self, command: &CommandId, now: UnixSeconds) {
        match self.finish_ended(command, now) {
            Ok(()) => {
                self.owner().put(command, None);
                // A start has the last sweep of its own, once each change was tried.
                if self.serves_a_set() {
                    self.pay_debts(now);
                }
            }
            Err(Waits(problem)) => tracing::warn!(
                %command,
                problem,
                "the end of a change of signed zones has a step left, and no other generation is \
                 taken until it worked"
            ),
        }
    }

    /// Withhold each name whose signing the change `command` ended with no proof, and no other one of it.
    /// The rows alone say of such a name that it can serve with no signature. The store itself protects a
    /// name whose end is still owed, and a target that failed ends no signing.
    ///
    /// The ledger can say that the end was proven, and then the witness needs no write. Where the ledger
    /// does not read, it says nothing, and the witness alone proves the end.
    ///
    /// # Errors
    ///
    /// The read of the change that failed. Nothing then says which names these are.
    fn withholds_ends_of(&self, command: &CommandId, now: UnixSeconds) -> Result<(), CommandError> {
        let decision = self.decision_of(command)?;
        let is_ended = |stored: &&StoredTarget| {
            stored.state == TargetState::Done && stored.target.fact == SignedFact::End
        };
        let ended = decision.iter().flat_map(|one| &one.targets);
        let mut apexes: Vec<Vec<u8>> = ended
            .filter(is_ended)
            .map(|stored| stored.target.apex.clone())
            .collect();
        let is_told = |decision: &SigningDecision| {
            self.says_the_end_of(decision).unwrap_or_else(|error| {
                let problem = error.to_string();
                tracing::warn!(
                    command = command.as_str(),
                    problem,
                    "the ledger does not say whether the end of a change of signed zones was proven, \
                     so the witness proves it once more"
                );
                false
            })
        };
        if let Some(decision) = decision.as_ref().filter(|_| !apexes.is_empty())
            && (is_told(decision)
                || self
                    .proven(decision, self.generations.current()?, now)
                    .is_ok())
        {
            apexes.clear();
        }
        if let Some(held) = self.witness_lock().as_mut() {
            held.set_unproven(command, apexes);
        }
        Ok(())
    }

    /// Withhold each name whose signing the change `command` ended, where a start could not judge that
    /// change for `error`. The first read of the witness says which names these are, and it needs nothing
    /// else of the change. One that ended no signing withholds nothing.
    ///
    /// # Errors
    ///
    /// `error`, where no read of the names worked after the last write of a change.
    pub(super) fn withholds_unread(
        &self,
        command: &CommandId,
        error: CommandError,
    ) -> Result<(), CommandError> {
        let mut held = self.witness_lock();
        let Some(held) = held.as_mut().filter(|held| !held.is_behind()) else {
            return Err(error);
        };
        let facts = held.protected();
        let ended = facts.ended_by(command).filter(|line| line.is_of_signing);
        let apexes: Vec<Vec<u8>> = ended.map(|line| line.apex.clone()).collect();
        let zones: Vec<String> = apexes.iter().map(|apex| apex_shown(apex)).collect();
        let problem = error.to_string();
        tracing::error!(
            command = command.as_str(),
            problem,
            withheld = zones.join(", "),
            "a change of signed zones could not be judged at the start. Each name whose signing it \
             ended, and each name below it, stays withheld until a later pass reads the change"
        );
        held.set_unproven(command, apexes);
        Ok(())
    }

    /// Whether the ledger has the last sentence of `decision` as one that was made. It gets that only
    /// after the proof of the end.
    fn says_the_end_of(&self, decision: &SigningDecision) -> Result<bool, StoreError> {
        let DecisionKind::Generation { revision, .. } = decision.head.kind else {
            return Ok(false);
        };
        let row = self.row_in_ledger(&decision.head.command)?;
        Ok(row.is_some_and(|row| {
            row.revision == Some(Revision::new(revision))
                && row.state == CommandState::Activated
                && row.problem == sentence_of(decision)
        }))
    }

    /// The row of `command` in the ledger, whose change of signed zones is at its end.
    fn row_in_ledger(&self, command: &CommandId) -> Result<Option<state::Recorded>, StoreError> {
        #[cfg(test)]
        if let Some(error) = walk::tests::untold() {
            return Err(error);
        }
        self.control.get(command)
    }

    /// The names that this start withholds until the end of `command` is proven.
    pub(super) fn withheld_for(&self, command: &CommandId) -> Vec<Vec<u8>> {
        let held = self.witness_lock();
        held.as_ref()
            .map_or_else(Vec::new, |held| held.unproven_of(command).to_vec())
    }

    fn finish_ended(&self, command: &CommandId, now: UnixSeconds) -> Result<(), Waits> {
        if self.settle_override(command, now)? {
            return Ok(());
        }
        let current = self.generations.current()?;
        let Some(decision) = self.decision_of(command)? else {
            // An earlier try forgot it, as its last step.
            return Ok(());
        };
        // So the ledger never says more than the store.
        let decision = match self.proven(&decision, current, now)? {
            Some(decision) if walk::is_settled(&decision) => decision,
            _ => return Err(Waits(String::from("its end is not proven"))),
        };
        if let Some(held) = self.witness_lock().as_mut() {
            held.set_proven(command);
        }
        self.owner().put(command, Some(State::Result));
        self.end_it(&decision, current, now)
    }

    /// Give the ledger the last sentence of the change `command`, whose cleanup is over, and then let
    /// its record go. Nobody waits for it.
    pub(super) fn tell(&self, command: &CommandId, now: UnixSeconds) -> Result<(), Waits> {
        let Some(decision) = self.decision_of(command)? else {
            return Ok(());
        };
        if decision.head.kind == DecisionKind::Leave {
            // A start gives the audit row its end after it published.
            return match self.serves_a_set() {
                true => self.settle_override(command, now).map(drop),
                false => Ok(()),
            };
        }
        if self.is_told_now(&decision)? && self.is_kept(&decision) {
            self.renewal_marks.set_told(command);
            return Ok(());
        }
        let current = self.generations.current()?;
        // So the ledger never says more than the store.
        match self.proven(&decision, current, now)? {
            Some(decision) if decision.head.end.is_some() => self.end_it(&decision, current, now),
            Some(_) => Err(Waits(String::from("its end is not proven"))),
            None => Ok(()),
        }
    }

    /// Whether the record of the ended change `command` has nothing left to say, and stays for its key
    /// file alone. A read that failed says no.
    fn is_told_and_kept(&self, command: &CommandId) -> bool {
        let Ok(Some(decision)) = self.decision_of(command) else {
            return false;
        };
        self.is_kept(&decision) && matches!(self.is_told_now(&decision), Ok(true))
    }

    /// Whether the ledger has the last sentence of `decision`, or no row that could take it: a restore
    /// can bring a ledger that does not know the command.
    fn is_told_now(&self, decision: &SigningDecision) -> Result<bool, Waits> {
        let DecisionKind::Generation { revision, .. } = decision.head.kind else {
            return Ok(false);
        };
        if self.waits_for_its_end(decision)? {
            return Ok(false);
        }
        let row = self.row_in_ledger(&decision.head.command)?;
        let row = row.filter(|row| row.revision == Some(Revision::new(revision)));
        Ok(row.is_none_or(|row| match row.state {
            CommandState::Received | CommandState::Staged => false,
            CommandState::Activated => row.problem == sentence_of(decision),
            _ => true,
        }))
    }

    /// The steps of the end of `decision`, whose end is proven.
    fn end_it(
        &self,
        decision: &SigningDecision,
        current: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<(), Waits> {
        let command = &decision.head.command;
        let failed = self.say_result(decision, current, now)?;
        self.end_override_of(decision, current, now)?;
        self.end_answer_of(command, now)?;
        if let Some(revision) = failed {
            self.generations.discard(revision)?;
        }
        for stored in &decision.targets {
            if stored.state == TargetState::Done {
                continue;
            }
            let Ok(id) = ZoneId::new(stored.target.zone_or_empty()) else {
                continue;
            };
            if let Prepared::Stays(why) = end::discard_own(&self.roots.state.path, &id, command)? {
                tracing::warn!(zone = %id, why, "a prepared signed version stays");
            }
        }
        self.drop_next_keys(decision)?;
        self.name_ended_keys(decision)?;
        let brings = |StoredTarget { target, .. }: &StoredTarget| {
            target.key_after.is_some() && target.key_before != target.key_after
        };
        if decision.targets.iter().any(brings) {
            self.renewal_marks.key_file_changed();
        }
        if decision.head.end.is_some() && self.is_kept(decision) {
            self.renewal_marks.set_told(command);
            tracing::info!(
                command = command.as_str(),
                "a key file of an ended signing stays at its place, so the record of that change stays \
                 too, and no later signature takes that key"
            );
        } else if decision.head.end.is_some() {
            self.on_store(current, |store, basis| {
                store.forget_decision(command, basis)
            })?;
        } else {
            // The record says which key file still goes, so it stays, and it holds no other writer.
            tracing::warn!(
                command = command.as_str(),
                "a change of signed zones is made, and the cleanup of a key file is left"
            );
        }
        Ok(())
    }

    /// Write how `decision` ended into the row of its command, where that row is the one of its
    /// generation and has no final state. It gives the revision that never ran, which then goes. A
    /// restore can bring a ledger in which the number belongs to another command, or in which it
    /// ran, and then no revision goes.
    fn say_result(
        &self,
        decision: &SigningDecision,
        current: Option<Revision>,
        now: UnixSeconds,
    ) -> Result<Option<Revision>, Waits> {
        let head = &decision.head;
        let DecisionKind::Generation { revision, .. } = head.kind else {
            return Ok(None);
        };
        let revision = Revision::new(revision);
        let runs = was_made(decision, current);
        let row = self.row_in_ledger(&head.command)?;
        let row = row.filter(|row| row.revision == Some(revision));
        let is_own = match &row {
            Some(row) => row.state != CommandState::Activated,
            None => self.control.by_revision(revision)?.is_none(),
        };
        let last = sentence_of(decision);
        match row {
            // The files of an end of signing go after its first sentence.
            Some(row)
                if row.state == CommandState::Activated
                    && runs
                    && ends_a_signing(decision)
                    && row.problem != last =>
            {
                self.control.set_state(
                    &head.command,
                    CommandState::Activated,
                    last.as_deref(),
                    now,
                )?;
            }
            Some(row) if !matches!(row.state, CommandState::Received | CommandState::Staged) => {}
            Some(_) => {
                let problem = head.end.as_ref().and_then(|end| end.problem.clone());
                let (state, problem) = match runs {
                    true => (CommandState::Activated, last),
                    false => (
                        CommandState::Failed,
                        Some(problem.unwrap_or_else(|| {
                            String::from("a restore ended the change before it ran")
                        })),
                    ),
                };
                self.control
                    .set_state(&head.command, state, problem.as_deref(), now)?;
                tracing::info!(
                    command = %head.command,
                    revision = revision.value(),
                    state = state.label(),
                    "the ledger has the end of a change of signed zones"
                );
            }
            None => tracing::warn!(
                command = %head.command,
                revision = revision.value(),
                "the ledger has no row for a change of signed zones that ended"
            ),
        }
        Ok((!runs && is_own && current != Some(revision)).then_some(revision))
    }

    /// Write off `command`, which has a revision and did not get as far as the pointer: it was not
    /// staged, or it changes a signed zone and no decision followed. The versions that this process
    /// made for it go first, and then the directory: a row
    /// that says `failed` is never finished, so nothing would look for it again. Where a step fails
    /// the owner keeps the command, and its row stays as it is. Whether it went.
    pub(in crate::command) fn write_off(&self, command: &CommandId, now: UnixSeconds) -> bool {
        match self.try_write_off(command, now) {
            Ok(()) => {
                self.owner().put(command, None);
                true
            }
            Err(error) => {
                tracing::error!(
                    %command,
                    error = %error.logged(),
                    "a command that did not reach its end could not be written off, and no other \
                     generation is taken until it is"
                );
                self.owner().put(command, Some(State::Dropping));
                false
            }
        }
    }

    /// [`Self::write_off`] for a command that the last run left. Where the directory of the key files
    /// is refused until a person acts, the prepared key file of the command cannot go. Then the row
    /// stays for the next start, because it alone names the file, and no other writer waits for it.
    pub(in crate::command) fn write_off_at_start(
        &self,
        command: &CommandId,
        now: UnixSeconds,
    ) -> bool {
        let brings = self.control.get(command);
        let brings =
            brings.is_ok_and(|row| row.as_ref().is_some_and(|row| KeysRow::of(row).is_some()));
        let fault = (self.key_files.as_ref())
            .filter(|_| brings)
            .and_then(|open| open().err())
            .filter(|fault| !next_keys::is_temporary(*fault));
        let Some(fault) = fault else {
            return self.write_off(command, now);
        };
        if self.drop_versions_of(command, now).is_err() {
            return self.write_off(command, now);
        }
        tracing::error!(
            %command,
            %fault,
            "a command with a new key file did not reach its end, and the key files do not open, so \
             its row waits for a later start"
        );
        false
    }

    /// Delete the prepared versions of `command`, which was not decided.
    fn drop_versions_of(&self, command: &CommandId, now: UnixSeconds) -> Result<(), Waits> {
        let (zones, _) = self.changes().dropped(command).unzip();
        let revision = self.control.get(command)?.and_then(|row| row.revision);
        self.versions_of(command, zones, revision)
            .and_then(|found| self.drop_prepared(found, Some(command), now))
            .map(drop)
    }

    fn try_write_off(&self, command: &CommandId, now: UnixSeconds) -> Result<(), CommandError> {
        let (zones, own) = self.changes().dropped(command).unzip();
        let row = self.control.get(command)?;
        let revision = row.as_ref().and_then(|row| row.revision);
        self.versions_of(command, zones, revision)
            .and_then(|found| self.drop_prepared(found, Some(command), now))
            .map_err(|Waits(problem)| {
                CommandError::Storage(StoreError::Failed {
                    operation: "deleting a prepared signed version",
                    problem,
                })
            })?;
        let Some(row) = row else {
            return Ok(());
        };
        let why = match row.state {
            CommandState::Received => NOT_STAGED,
            CommandState::Staged => NOT_DECIDED,
            _ => return Ok(()),
        };
        // The row alone names the key file that the change prepared.
        if let Some(keys) = KeysRow::of(&row)
            && let Ok(id) = ZoneId::new(&keys.zone)
        {
            let dropped = self.drop_undecided_file(command, &id, &keys, now);
            dropped.map_err(|Waits(problem)| {
                CommandError::Storage(StoreError::Failed {
                    operation: "deleting a prepared key file",
                    problem,
                })
            })?;
        }
        let why = own.as_deref().unwrap_or(why);
        if let Some(revision) = row.revision {
            self.generations.discard(revision)?;
        }
        self.control
            .set_state(command, CommandState::Failed, Some(why), now)?;
        Ok(())
    }
}

/// The digest of each file of `files` at `path` or below it.
pub(super) fn digests_below(files: &FileSet, path: &Path) -> Vec<(PathBuf, [u8; 32])> {
    let all = manifest_of(files).into_iter();
    all.filter(|file| file.path.starts_with(path))
        .map(|file| (file.path, file.digest))
        .collect()
}

/// The command whose change made the version of `header`, or `None` for a version of no decision.
fn made_by(header: &Header) -> Option<CommandId> {
    match &header.made().change {
        Change::Decision { command } => CommandId::new(command),
        _ => None,
    }
}

/// The words of a change that runs, and that a restore ended before each zone was done.
pub(super) const RESTORED: &str = "a restore ended the rest of the change";

/// Whether the words `problem` of a change that runs, as [`sentence_of`] made them, say that the zone
/// `id` has what the change gave it. The words of the zones that failed come first, so a text at the
/// limit that names no ended signing can lack one of them, and says no.
pub(super) fn is_done_for(problem: Option<&str>, id: &ZoneId) -> bool {
    let own = format!("zone {id}: ");
    problem.is_none_or(|problem| {
        let is_cut = problem.len() > MAX_TEXT - 4 && !problem.contains(ENDED);
        !is_cut
            && !problem.starts_with(RESTORED)
            && !problem.starts_with(&own)
            && !problem.contains(&format!("{BETWEEN}{own}"))
    })
}

/// What a zone says first that failed after its new key file came into place.
const KEY_STAYS: &str = "its new key file is in place and stays, but the change failed: ";

/// `problem` of a zone that failed, where `brings_a_key` says that its new key file is in place.
/// [`has_key_of`] reads this form.
pub(super) fn failed_with(problem: &str, brings_a_key: bool) -> String {
    let stays = if brings_a_key { KEY_STAYS } else { "" };
    format!("{stays}{problem}")
}

/// Whether the new key file of the zone `id` came into place by a change that runs, where `problem` has
/// its words. `None` where a restore ended the change, because nothing says it then.
pub(super) fn has_key_of(problem: Option<&str>, id: &ZoneId) -> Option<bool> {
    if problem.is_some_and(|problem| problem.starts_with(RESTORED)) {
        return None;
    }
    let own = format!("zone {id}: {KEY_STAYS}");
    let stays = problem.is_some_and(|problem| {
        problem.starts_with(&own) || problem.contains(&format!("{BETWEEN}{own}"))
    });
    Some(stays || is_done_for(problem, id))
}

/// What stands between the words of two zones.
pub(super) const BETWEEN: &str = "; ";

/// Whether `decision` ends the signing of a zone.
fn ends_a_signing(decision: &SigningDecision) -> bool {
    let ends = |stored: &StoredTarget| stored.target.fact == SignedFact::End;
    decision.targets.iter().any(ends)
}

/// Whether the change of `decision`, which has no zone to bring to its end any more, was made.
///
/// A restore writes that into the record of a change that it ends. An older one did not, or did not
/// know it. A zone that settles only after the pointer moved then says it, and else `current`, the
/// revision that the pointer names.
pub(super) fn was_made(decision: &SigningDecision, current: Option<Revision>) -> bool {
    let Some(end) = &decision.head.end else {
        // A cleanup is left, and that is only so after the pointer moved.
        return true;
    };
    let is_after = |stored: &StoredTarget| {
        let is_early = matches!(stored.target.row, TargetRow::Unsigned(_))
            && stored.target.fact == SignedFact::Keep;
        stored.state == TargetState::Done && !is_early
    };
    let is_current = match decision.head.kind {
        DecisionKind::Generation { revision, .. } => current == Some(Revision::new(revision)),
        _ => false,
    };
    match end.result {
        DecisionResult::Applied => true,
        DecisionResult::Failed => false,
        DecisionResult::Void => {
            let known = end.made;
            known.unwrap_or_else(|| is_current || decision.targets.iter().any(is_after))
        }
    }
}
