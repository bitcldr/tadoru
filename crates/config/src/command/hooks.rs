//! The test hooks of the command applier: the points where a test stops a save as a crash stops
//! it, the faults of a projection and of a read of the ledger, the steps of a test between the
//! commands of a pass, what a test reads in place of the place of the telemetry store, and the
//! setters that a test of another crate calls. The module is behind `cfg(test)` or debug
//! assertions with `test-support`, so no release binary holds one. `command.rs` holds the
//! fallbacks of a build without it, which give what the applier does alone. A hook of the tests
//! of this crate alone has its fallback here too, for a debug build with the feature. Each setter
//! names the gate of the module again, so the scan of the names finds it gated. The probes of the
//! gate of a weaker channel serve the tests of this crate alone, each behind `test` with a fallback
//! of the same name that does nothing.

use std::cell::Cell;
#[cfg(test)]
use std::cell::RefCell;
use std::path::Path;

use settings::error::ConfigError;
use state::StoreError;
use tadoru_core::CommandId;
use tadoru_core::query_log_settings::{Room, Storage};

#[cfg(test)]
use super::applying::TurnHook;
use super::applying::{Locked, Purpose};
use super::touched::wider::{WIDER, Wider};
#[cfg(test)]
use super::{Command, CommandOutcome};
use super::{CommandError, ConfigManager};
use crate::generation::FileSet;
#[cfg(test)]
use tadoru_core::Again;

/// What a manager holds for its hooks: whether it writes as an older build did, and the reader of
/// the place of the telemetry store that a test gave. Each field is behind the gate of its hook.
pub(crate) struct Held {
    /// Write a file under a name the walk skips, or a new name outside ASCII, as a build before
    /// those refusals did, so a test can make the revision such a build left behind
    /// ([`older_build_for_tests`]).
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    older_build: std::sync::atomic::AtomicBool,
    /// Refuse the next judge that saves nothing ([`refuse_dry_judge_for_tests`]).
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    dry_refuses: std::sync::atomic::AtomicBool,
    /// The place of the telemetry store that a `node.toml` asks for, in the tests of the write
    /// path, where a test sets how it is read ([`ConfigManager::places_for_tests`]).
    #[cfg(test)]
    places: std::sync::OnceLock<PlaceOfText>,
    /// The settings that a test takes for those with a wider word ([`ConfigManager::wider_for_tests`]).
    #[cfg(test)]
    wider: std::sync::OnceLock<&'static [Wider]>,
}

/// The settings with a wider word: those that a test gave, or those of this build.
#[cfg(test)]
pub(super) fn wider(held: &Held) -> &'static [Wider] {
    held.wider.get().copied().unwrap_or(WIDER)
}

/// A build that is no test of this crate has its own settings.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn wider(_: &Held) -> &'static [Wider] {
    WIDER
}

/// What a new manager holds for its hooks: no older build, and no reader of the place.
pub(super) fn held() -> Held {
    Held {
        #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
        older_build: std::sync::atomic::AtomicBool::new(false),
        #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
        dry_refuses: std::sync::atomic::AtomicBool::new(false),
        #[cfg(test)]
        places: std::sync::OnceLock::new(),
        #[cfg(test)]
        wider: std::sync::OnceLock::new(),
    }
}

/// Whether `held` writes as an older build did, as [`older_build_for_tests`] set it.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub(super) fn older_build(held: &Held) -> bool {
    held.older_build.load(std::sync::atomic::Ordering::SeqCst)
}

/// A test build without debug assertions writes as this build does.
#[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
#[inline(always)]
pub(super) fn older_build(_: &Held) -> bool {
    false
}

/// Make `manager` write a file under a name the walk skips, or a new name outside ASCII or in
/// another case, while `on`, as a build before those refusals did, so a test can make the revision
/// such a build left behind. Only in a test build with debug assertions: `cargo build --release
/// --all-targets` turns `test-support` on for the binary as well, and the release binary must not
/// hold a way past the refusal.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub fn older_build_for_tests(manager: &ConfigManager, on: bool) {
    manager
        .hooks
        .older_build
        .store(on, std::sync::atomic::Ordering::SeqCst);
}

/// Make the next judge of `manager` that saves nothing refuse the change, whatever it is, and the
/// save after it judge it as always. For a test of a save that passes where the judge of the grants
/// before it refused, as where the clock is set in between.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub fn refuse_dry_judge_for_tests(manager: &ConfigManager) {
    manager
        .hooks
        .dry_refuses
        .store(true, std::sync::atomic::Ordering::SeqCst);
}

/// The refusal that [`refuse_dry_judge_for_tests`] asks for, once, of a `run` that saves nothing.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub(super) fn dry_judge_refuses(held: &Held, run: super::Run) -> Result<(), CommandError> {
    let refuses = run != super::Run::Save
        && held
            .dry_refuses
            .swap(false, std::sync::atomic::Ordering::SeqCst);
    match refuses {
        true => Err(CommandError::Invalid(ConfigError::invalid(
            Path::new("test"),
            "payload",
            String::from("a test refuses this judge"),
        ))),
        false => Ok(()),
    }
}

/// A test build without debug assertions judges as this build does.
#[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
#[inline(always)]
pub(super) fn dry_judge_refuses(_: &Held, _: super::Run) -> Result<(), CommandError> {
    Ok(())
}

/// What reads the place of the telemetry store from the bytes of a `node.toml`, in a test.
#[cfg(test)]
pub(crate) type PlaceOfText = fn(&[u8]) -> Option<(Storage, Room)>;

#[cfg(test)]
impl ConfigManager {
    /// Read the place of the telemetry store that a `node.toml` asks for through `place`, in the
    /// running revision and in the revision that a command makes, as the keys of `node.toml` are.
    /// `None` from it is a file whose place does not read. Only in the tests of this crate, so no
    /// build of the server holds it.
    pub(crate) fn places_for_tests(&self, place: PlaceOfText) {
        assert!(
            self.hooks.places.set(place).is_ok(),
            "one reader of the place for each manager"
        );
    }

    /// Take the settings of `table` for those with a wider word. Only in the tests of this crate.
    #[cfg(debug_assertions)]
    pub(super) fn wider_for_tests(&self, table: &'static [Wider]) {
        assert!(
            self.hooks.wider.set(table).is_ok(),
            "one table for each manager"
        );
    }

    /// What a directory holds, as a file set, with the same bounds and the same
    /// refusals the rest of this crate applies.
    pub(crate) fn files_in(&self, directory: &Path) -> Result<FileSet, CommandError> {
        super::read_set(directory).map_err(CommandError::Invalid)
    }

    /// Apply a list of changes, deciding and applying under one lock.
    ///
    /// `decide` is given the revision that is running and returns the commands
    /// to apply, together with whatever else it worked out. It runs inside the
    /// lock, so what it read is still true when the commands go in.
    ///
    /// The second half of that pair is why this is generic. The caller needs
    /// what its own decision found, and a closure cannot return it any other
    /// way: passing values out through a `Mutex` per finding is what this
    /// replaced, and a third finding was one mutex too many.
    pub(crate) fn apply_all<F, T>(
        &self,
        decide: F,
        now: i64,
    ) -> Result<(Vec<CommandOutcome>, T), CommandError>
    where
        F: FnOnce(tadoru_core::Revision) -> Result<(Vec<Command>, T), CommandError>,
        T: Default,
    {
        let mut hands = super::signing::turn::Hands::whole();
        let turn = super::signing::turn::Turn::new(&mut hands);
        self.apply_all_with((self.applier.lock(), &turn), decide, Again::Never, now)
    }
}

/// The place that a test reads from the `node.toml` of `files` in place of the place that the file
/// asks for, where a test gave a reader of it to `held` and the reader gives one.
#[cfg(test)]
pub(super) fn place_of_node(held: &Held, files: &FileSet) -> Option<(Storage, Room)> {
    let place = held.places.get()?;
    let (contents, _) = files.get(Path::new(settings::node::FILE))?;
    place(contents)
}

/// A build that is no test of this crate reads the place that the file asks for.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn place_of_node(_: &Held, _: &FileSet) -> Option<(Storage, Room)> {
    None
}

/// What the reader of a test gives for the bytes `text` of a `node.toml`, where a test gave one
/// to `held`: the place, or `None` for bytes whose place does not read.
#[cfg(test)]
pub(super) fn place_read(held: &Held, text: &[u8]) -> Option<Option<(Storage, Room)>> {
    held.places.get().map(|place| place(text))
}

/// A build that is no test of this crate reads the bytes as `node.toml`.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn place_read(_: &Held, _: &[u8]) -> Option<Option<(Storage, Room)>> {
    None
}

/// Where a test stops the applier as a crash stops it: before the record of the command, before
/// the flip of its generation, or after the flip and before the projection into the config root.
/// A test of the binary reaches two of them, through [`crash_next_stage_for_tests`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CrashBefore {
    Record,
    /// Past the set of files, before what it changes is read.
    Changes,
    /// Past that read, before the checks of the set and the write of what it changes.
    Judge,
    /// After the values of the change, before its generation is staged.
    Stage,
    /// Past the stage of the directory, before the row says `staged`.
    Mark,
    /// Past the stage, before the rows of the serial witness.
    Rows,
    /// Past the rows of the serial witness, before the flip.
    Flip,
    /// Past the flip, before the warnings of a hand edit whose serial did not move.
    UnmovedWarning,
    Projection,
    /// Past the flip of a staged revision that a start finishes, before its row says `activated`.
    Finished,
}

thread_local! {
    /// The point of the next crash that a test asked for on this thread.
    pub(crate) static CRASH_BEFORE: Cell<Option<CrashBefore>> = const { Cell::new(None) };
}

/// A panic at `at`, where a test asked for one there, so nothing after it is written: what a crash
/// leaves. The test catches it and opens the roots again, as a start does. Under the gate of the
/// module, so a test of the binary reaches the points that [`crash_next_stage_for_tests`] sets.
pub(super) fn crash_before(at: CrashBefore) {
    if CRASH_BEFORE.with(Cell::get) == Some(at) {
        CRASH_BEFORE.with(|crash| crash.set(None));
        panic!("a crash before the {at:?}, for a test");
    }
}

/// [`crash_before`], at a point that only the tests of this crate reach.
#[cfg(test)]
pub(super) fn crash_before_in_tests(at: CrashBefore) {
    crash_before(at);
}

/// A build that is no test of this crate does not stop at a point of its tests.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn crash_before_in_tests(_: CrashBefore) {}

/// Make the next save of this thread panic past the stage of its generation: before the row says
/// `staged` where `marked` is false, and before the flip where it is true. For a test of a start
/// after a first adoption that stopped there.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn crash_next_stage_for_tests(marked: bool) {
    let at = match marked {
        true => CrashBefore::Flip,
        false => CrashBefore::Mark,
    };
    CRASH_BEFORE.with(|crash| crash.set(Some(at)));
}

/// A step of a test, given the place of the command that comes next ([`BEFORE_COMMAND`]).
#[cfg(test)]
pub(crate) type Step = Box<dyn FnMut(usize)>;

#[cfg(test)]
thread_local! {
    /// A step of a test before the command at each place of an `apply_all` on this thread, after
    /// every command before it, with its projection and its prune: a save of a person in the middle
    /// of a pass of the watcher, or a panic, which is what a crash there leaves.
    pub(crate) static BEFORE_COMMAND: RefCell<Option<Step>> = const { RefCell::new(None) };
    /// A step of a test after the outcome of the command at each place of an `apply_all` on this
    /// thread, before its lists leave the record of what the pass owes.
    pub(crate) static AFTER_COMMAND: RefCell<Option<Step>> = const { RefCell::new(None) };
    /// What a test runs with the turn of the lock before the command at the place given: a change
    /// of what the applier holds in the middle of a pass.
    pub(in crate::command) static TURN_BEFORE: RefCell<Option<(usize, TurnHook)>> =
        const { RefCell::new(None) };
}

/// Run the step of [`BEFORE_COMMAND`] before the command at place `at`, and the one of
/// [`TURN_BEFORE`] for that place, where a test set one.
#[cfg(test)]
pub(super) fn before_command(at: usize, locked: Locked<'_>) {
    let turn = TURN_BEFORE.with(|kept| kept.borrow_mut().take_if(|(place, _)| *place == at));
    if let Some((_, turn)) = turn {
        turn(locked);
    }
    let step = BEFORE_COMMAND.with(|step| step.borrow_mut().take());
    if let Some(mut step) = step {
        step(at);
        BEFORE_COMMAND.with(|kept| *kept.borrow_mut() = Some(step));
    }
}

/// A build that is no test of this crate runs no step between the commands of a pass.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn before_command(_: usize, _: Locked<'_>) {}

/// Run the step of [`AFTER_COMMAND`] after the outcome of the command at place `at`.
#[cfg(test)]
pub(super) fn after_command(at: usize) {
    let step = AFTER_COMMAND.with(|step| step.borrow_mut().take());
    if let Some(mut step) = step {
        step(at);
        AFTER_COMMAND.with(|kept| *kept.borrow_mut() = Some(step));
    }
}

/// A build that is no test of this crate runs no step between the commands of a pass.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn after_command(_: usize) {}

#[cfg(test)]
thread_local! {
    /// Whether the next projection on this thread fails before it writes anything, as a full
    /// disk or a directory that cannot be written fails it.
    pub(crate) static FAIL_NEXT_PROJECTION: Cell<bool> = const { Cell::new(false) };
    /// Whether the next read of the commands that rows of changes of records name fails in
    /// `recover`, for a test.
    pub(crate) static FAIL_RECORD_COMMANDS: Cell<bool> = const { Cell::new(false) };
}

/// The error of the projection into the config root `root`, where a test asked for the next one
/// on this thread to fail ([`FAIL_NEXT_PROJECTION`]).
#[cfg(test)]
pub(super) fn projection_fails(root: &Path) -> Option<ConfigError> {
    FAIL_NEXT_PROJECTION
        .with(|fail| fail.replace(false))
        .then(|| ConfigError::invalid(root, "projection", "a projection that fails, for a test"))
}

/// A build that is no test of this crate fails no projection of its own.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn projection_fails(_: &Path) -> Option<ConfigError> {
    None
}

/// The error of the read of the commands that rows of changes of records name, where a test asked
/// for the next one on this thread to fail ([`FAIL_RECORD_COMMANDS`]).
#[cfg(test)]
pub(super) fn record_commands_fail() -> Option<StoreError> {
    FAIL_RECORD_COMMANDS
        .with(|fail| fail.replace(false))
        .then(|| StoreError::Refused {
            problem: String::from("the commands of the rows do not read, for a test"),
        })
}

/// A build that is no test of this crate takes the read as the ledger gives it.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn record_commands_fail() -> Option<StoreError> {
    None
}

/// The seconds that a test adds to the time at which a command finished, so the time of its
/// generation and of its row differ ([`super::record_times`]).
#[cfg(test)]
pub(super) fn finished_later() -> i64 {
    super::record_times::FINISHED_LATER.with(Cell::get)
}

/// A build that is no test of this crate adds nothing to the time.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn finished_later() -> i64 {
    0
}

/// Make the state file that a manager of a test opens over, as a start makes it: with no witness
/// where a build with debug assertions can drop it, so the first start of a test seeds it.
#[cfg(test)]
pub(super) fn state_file_of_a_test(state_root: &Path) -> Result<(), CommandError> {
    #[cfg(debug_assertions)]
    state::state_file::testing::state_file_where_none(state_root)?;
    #[cfg(not(debug_assertions))]
    state::state_file::testing::state_file_made(state_root)?;
    Ok(())
}

/// A build that is no test of this crate opens over the state file that a start made.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn state_file_of_a_test(_: &Path) -> Result<(), CommandError> {
    Ok(())
}

/// How many rows one write of the seed of the witness carries: `batch`, or one in a test of this
/// crate, so a seed of two zones takes two writes.
#[cfg(test)]
pub(super) fn seed_batch(_: usize) -> usize {
    1
}

/// A build that is no test of this crate seeds in batches of `batch`.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn seed_batch(batch: usize) -> usize {
    batch
}

thread_local! {
    /// Whether the judgment of a command on this thread admits a set of any count, as a build
    /// before the file limit did, so a test can make the larger set that such a build left behind.
    static AS_AN_OLDER_BUILD: Cell<bool> = const { Cell::new(false) };
    /// The count of files of a new set on this thread, where a test gave one in place of
    /// [`super::MAX_FILES`].
    static FILE_LIMIT: Cell<Option<usize>> = const { Cell::new(None) };
}

/// Make the judgment of each command on this thread admit a set of any count, as a build before
/// [`super::MAX_FILES`] did, while `on` holds. For a test of a server, a recovery or an archive
/// that such a build left with more files.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn admit_any_count_for_tests(on: bool) {
    AS_AN_OLDER_BUILD.with(|older| older.set(on));
}

/// Whether a test asked for the count of an older build on this thread.
pub(super) fn as_an_older_build() -> bool {
    AS_AN_OLDER_BUILD.with(Cell::get)
}

/// Make a new set on this thread hold `limit` files at most in place of [`super::MAX_FILES`], in
/// the judgment of a command and in a restore, until it is `None` again. A test of a set past the
/// count then writes a set of a few files, not thousands. The count of a set already recorded does
/// not change.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn limit_files_for_tests(limit: Option<usize>) {
    FILE_LIMIT.with(|held| held.set(limit));
}

/// How many files a new set may hold: [`super::MAX_FILES`], or the count that a test gave on this
/// thread. Each check of the count of a new set reads it here.
pub(super) fn max_files() -> usize {
    FILE_LIMIT.with(Cell::get).unwrap_or(super::MAX_FILES)
}

/// Publish `view` in place of the one the applier of `manager` built, for the tests of a reader.
/// The next writer builds its own again.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn publish_view_for_tests(manager: &ConfigManager, view: super::view::ZoneView) {
    manager.view.store(Some(std::sync::Arc::new(view)));
}

/// Stop zone `zone` in the process of `manager`, as a journal that does not read any more stops it.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn stop_zone_for_tests(manager: &ConfigManager, zone: &zone::ZoneId) {
    manager.hold_plain().locked().stop_zone(zone, "a test");
}

/// Note that zone `zone` is due for a checkpoint now in `manager`, for a test of the binary, which
/// cannot send a thousand updates.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn note_due_for_tests(manager: &ConfigManager, zone: &zone::ZoneId) {
    use super::zone_files::checkpoint::{Due, Why};
    let place = manager.journal_head(zone).map_or(
        state::JournalPlace {
            journal: [0; 16],
            sequence: 0,
        },
        |head| state::JournalPlace {
            journal: head.journal,
            sequence: head.sequence,
        },
    );
    manager
        .checkpoints
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .due
        .insert(
            zone.clone(),
            Due {
                place,
                since: std::time::Instant::now(),
                why: Why::Limit,
            },
        );
}

/// Make the limits of the triggers of the checkpoints of `manager` `transactions` and `bytes`, for
/// a test that cannot send a thousand updates.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn set_checkpoint_limits_for_tests(manager: &ConfigManager, transactions: u64, bytes: u64) {
    let mut checkpoints = manager
        .checkpoints
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    checkpoints.limits.transactions = transactions;
    checkpoints.limits.bytes = bytes;
}

/// Make the caps of the room of `manager` `file` and `set`, for a test whose files are small.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn set_room_for_tests(manager: &ConfigManager, file: u64, set: u64) {
    manager
        .checkpoints
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .caps = super::zone_files::room::Caps { file, set };
}

/// Make a row of the ledger that does not read hold every zone of `manager`, for a test of what a
/// reader is told of such a hold.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn hold_every_zone_for_tests(manager: &ConfigManager) {
    let row = String::from("a test");
    manager
        .owed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(None, super::Owed::Unread { row });
}

/// Hold the lock of the witness of `manager` until the value goes, as a writer holds it through
/// its sync, for a test of a reader that must not wait for it.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn hold_witness_for_tests(manager: &ConfigManager) -> impl Sized + '_ {
    manager.witness_lock()
}

/// Hold the lock of the command applier of `manager` until the value goes, as a load, a check or a
/// publish holds it, for a test of a reader that must not wait for it. `None` where the applier is
/// closed.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn hold_applier_for_tests(manager: &ConfigManager) -> Option<impl Sized + '_> {
    manager.hold_for(Purpose::Read).ok()
}

/// How many writers wait for the lock of the command applier of `manager`, for a test that holds it
/// and waits until a change stands in the line.
impl ConfigManager {
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn writers_waiting_for_tests(&self) -> usize {
        self.applier.waiting()
    }
}

/// Let the saves of `manager` sign zones by the clock of the host, which counts as synchronized, for a test
/// of another crate. The file of the clock comes into `directory`.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub fn sign_by_the_host_for_tests(manager: &ConfigManager, directory: &std::path::Path) {
    let clock = zone_store::zone_clock::synchronized_for_tests(directory);
    manager.zones().sign_by(std::sync::Arc::new(clock));
}

/// Hold the change of signed zones of `command` open in `manager`, where `open`, as one whose steps
/// go on, so every other writer waits, or else let it go: for a test of what a caller does with
/// the refusal.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn open_change_for_tests(manager: &ConfigManager, command: &CommandId, open: bool) {
    let state = open.then_some(super::applying::owner::State::Walking);
    manager.hold_plain().locked().owner().put(command, state);
}

/// Hold the change of signed zones of `command` open from right before the command at place `at` of
/// the next pass on this thread ([`TURN_BEFORE`]).
#[cfg(test)]
pub(crate) fn open_change_before(at: usize, command: CommandId) {
    let state = Some(super::applying::owner::State::Walking);
    let opens: TurnHook = Box::new(move |locked| locked.owner().put(&command, state));
    TURN_BEFORE.with(|turn| *turn.borrow_mut() = Some((at, opens)));
}

/// Skip the check of a hand edit on this thread, for the rest of a test of another crate that
/// edits the `zone.toml` of a local root, which the check refuses as a zone of another kind. The
/// commands of the test run on the thread that calls this.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn uncheck_hand_edits_for_tests() {
    super::hand_edit::uncheck_hand_edits();
}

#[cfg(test)]
thread_local! {
    /// The paths of the running revision that the gate of a weaker channel read on this thread,
    /// while a test of this crate counts them, and what the test runs after each read.
    static GATE_READS: std::cell::RefCell<Option<GateReads>> =
        const { std::cell::RefCell::new(None) };
    /// What a test of this crate runs on this thread between the gate of a weaker channel and the
    /// stage or the judge of a dry run, with the build of the gate.
    static AFTER_THE_GATE: std::cell::RefCell<Option<GateProbe>> =
        const { std::cell::RefCell::new(None) };
}

/// What a test of this crate runs between the gate of a weaker channel and the stage.
#[cfg(test)]
type GateProbe = Box<dyn FnMut(&super::downgrade::Built)>;

/// The reads of the gate of a weaker channel that a test of this crate counts on this thread.
#[cfg(test)]
struct GateReads {
    read: Vec<std::path::PathBuf>,
    after: Box<dyn FnMut(&std::path::Path)>,
}

/// Note that the gate of a weaker channel read `path` of the running revision, where a test of this
/// crate counts the reads on this thread, and run what the test runs after a read.
#[cfg(test)]
pub(super) fn gate_read(path: &std::path::Path) {
    let held = GATE_READS.with(|reads| reads.borrow_mut().take());
    if let Some(mut reads) = held {
        reads.read.push(path.to_path_buf());
        (reads.after)(path);
        GATE_READS.with(|held| *held.borrow_mut() = Some(reads));
    }
}

/// A build that is no test of this crate counts no read.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn gate_read(_path: &std::path::Path) {}

/// Run `run`, with `after` after each read of a file of the running revision by the gate of a
/// weaker channel on this thread, and give what it gave with the path of each such read.
#[cfg(test)]
pub(super) fn gate_reads_for_tests<T>(
    after: impl FnMut(&std::path::Path) + 'static,
    run: impl FnOnce() -> T,
) -> (T, Vec<std::path::PathBuf>) {
    let reads = GateReads {
        read: Vec::new(),
        after: Box::new(after),
    };
    GATE_READS.with(|held| *held.borrow_mut() = Some(reads));
    let given = run();
    let read = GATE_READS.with(|held| held.borrow_mut().take().map(|reads| reads.read));
    (given, read.unwrap_or_default())
}

/// Run the probe that a test of this crate set on this thread with `built`, the build of the gate
/// of a weaker channel, between the gate and the stage or the judge of a dry run.
#[cfg(test)]
pub(super) fn after_the_gate(built: &super::downgrade::Built) {
    let probe = AFTER_THE_GATE.with(|probe| probe.borrow_mut().take());
    if let Some(mut probe) = probe {
        probe(built);
        AFTER_THE_GATE.with(|held| *held.borrow_mut() = Some(probe));
    }
}

/// A build that is no test of this crate runs no probe.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn after_the_gate(_built: &super::downgrade::Built) {}

/// Run `run` with `probe` between the gate of a weaker channel and the stage or the judge of a dry
/// run on this thread, and give what it gave.
#[cfg(test)]
pub(super) fn after_the_gate_for_tests<T>(
    probe: impl FnMut(&super::downgrade::Built) + 'static,
    run: impl FnOnce() -> T,
) -> T {
    AFTER_THE_GATE.with(|held| *held.borrow_mut() = Some(Box::new(probe)));
    let given = run();
    AFTER_THE_GATE.with(|held| *held.borrow_mut() = None);
    given
}
