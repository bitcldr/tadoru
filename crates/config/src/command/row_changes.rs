//! What a save writes into the row of its command once, after its checks: the files that its set
//! changes, and the settings of each. The set is the one that the checks leave, with each serial
//! that the serve gate moved, or the set that the command asked for where a check refuses it.
//!
//! A record for a reader, which the configuration does not depend on. So a failure here is logged
//! and does not fail the command, and a dry run, which never reaches the write, records nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::{Command, CommandError, ConfigManager, Payload, read_recorded, touched_paths};
use crate::generation::{FileEntry, FileSet, digest_of};
use settings::changes::{Changes, Side, changes_between};
use tadoru_core::Revision;

impl ConfigManager {
    /// What the set `files` of `command`, made from revision `current`, changes, for the row of
    /// the command. `moved` names each file that the serve gate rewrote beside the payload, so its
    /// digest is read from `files` and not from the record of `current`. Nothing is written.
    ///
    /// A text past what the row holds ([`state::MAX_CHANGES_BYTES`]) is written again with the
    /// files alone, so the row still names each file. Names that TOML escapes many times over can
    /// make it so, though each is at most [`Changes::MAX_NAME_BYTES`].
    pub(super) fn changes_for(
        &self,
        command: &Command,
        current: Option<Revision>,
        files: &FileSet,
        moved: &[PathBuf],
    ) -> Option<Changes> {
        let mut rewritten = rewritten_paths(&command.payload);
        if let Some(rewritten) = rewritten.as_mut() {
            rewritten.extend(moved.iter().cloned());
        }
        let changes = self.changes_of(current, files, rewritten.as_ref())?;
        // Every save of the tests holds the digests that it takes from the record to the ones that
        // a hash of the whole set gives.
        #[cfg(test)]
        if rewritten.is_some() {
            assert_eq!(
                Some(&changes),
                self.changes_of(current, files, None).as_ref(),
                "the digests of the record give what a hash of the whole set gives"
            );
        }
        Some(changes)
    }

    /// Write `changes`, what a save changes, into the row of its command `id`, once. A failure is
    /// logged and does not fail the command: the row is a record for a reader.
    pub(super) fn store_changes(&self, id: &tadoru_core::CommandId, changes: Option<Changes>) {
        let Some(changes) = changes else {
            return;
        };
        let written = row_text(changes)
            .map_err(CommandError::Invalid)
            .and_then(|text| {
                self.control
                    .set_changes(id, &text)
                    .map_err(CommandError::from)
            });
        if let Err(error) = written {
            tracing::warn!(
                command = %id,
                error = %error.logged(),
                "what this change changes could not be written down, so its row in the history \
                 does not say"
            );
        }
    }

    /// Write `changes` with the lists of a convert, `lists`, into the row of its command `id`, once.
    /// The answer of a repeat of the convert reads the lists there, so a failure fails the convert,
    /// before anything is staged.
    pub(super) fn store_converted(
        &self,
        id: &tadoru_core::CommandId,
        changes: Option<Changes>,
        lists: &super::convert::ConvertLists,
    ) -> Result<(), CommandError> {
        #[cfg(test)]
        if FAIL_CONVERTED.with(|fail| fail.replace(false)) {
            return Err(CommandError::Storage(state::StoreError::Failed {
                operation: "writing down what a command changed",
                problem: String::from("the test failed the write"),
            }));
        }
        let lists = super::convert::lists_text(lists)?;
        let room = state::MAX_CHANGES_BYTES.saturating_sub(lists.len() + 1);
        let text = row_text_within(changes.unwrap_or_default(), room)?;
        self.control.set_changes(id, &format!("{text}\n{lists}"))?;
        Ok(())
    }

    /// Write `changes` with the new key file of `row` into the row of its command `id`, once. The answer
    /// of a repeat and the end of a cut change read the key file there, so a failure fails the change,
    /// before anything is staged.
    pub(super) fn store_changes_with_keys(
        &self,
        id: &tadoru_core::CommandId,
        changes: Option<Changes>,
        row: &state::KeysRow,
    ) -> Result<(), CommandError> {
        let own = row.room_beside()?;
        let text = row_text_within(changes.unwrap_or_default(), own)?;
        self.control.set_changes_with_keys(id, &text, row)?;
        Ok(())
    }

    /// What `files` changes from revision `current`, as its record gives it: the digest of each
    /// file from its manifest, and the text of a settings file whose digest differs, read from the
    /// directory of that revision and held to its record.
    ///
    /// The digests go first, with no text, which bounds the list of files. Then each listed file
    /// of settings takes its running text, one file at a time, so the save holds one running text
    /// beside its set and never all of them. A running file that does not match its record gives
    /// no `settings`: a rollback is the way out of a damaged generation, and must not need it to
    /// read. `None` where the record of `current` does not read, which only a rollback gets this
    /// far with.
    ///
    /// Where `rewritten` names the paths that the command can have changed, each other path of
    /// `files` takes the digest that the record of `current` gives it, and is not hashed again
    /// under the lock: step 1 built the set on `current` after it checked its directory against
    /// that record (`verified_base`). `None` hashes every file.
    fn changes_of(
        &self,
        current: Option<Revision>,
        files: &FileSet,
        rewritten: Option<&BTreeSet<PathBuf>>,
    ) -> Option<Changes> {
        let Some(revision) = current else {
            return Some(changes_between(&Side::new(), &Side::of_set(files)));
        };
        let generation = match self.recorded_generation(revision) {
            Ok(Some(generation)) => generation,
            Ok(None) => {
                tracing::warn!(
                    revision = revision.value(),
                    "the record of the running generation cannot be read, so the row of this \
                     change does not say what it changes"
                );
                return None;
            }
            Err(error) => {
                tracing::warn!(
                    revision = revision.value(),
                    error = %error.logged(),
                    "the record of the running generation cannot be read, so the row of this \
                     change does not say what it changes"
                );
                return None;
            }
        };
        // Keyed by the path as the set spells it, as `already_running` reads a manifest.
        let entries: BTreeMap<PathBuf, &FileEntry> = generation
            .manifest
            .iter()
            .map(|entry| (entry.path.components().collect(), entry))
            .collect();
        let mut before = Side::new();
        for (path, entry) in &entries {
            before.insert(path.clone(), entry.digest, None);
        }
        let mut after = Side::new();
        for (path, (bytes, _)) in files {
            let digest = match (rewritten, entries.get(path)) {
                (Some(rewritten), Some(entry)) if !rewritten.contains(path) => entry.digest,
                _ => digest_of(bytes),
            };
            after.insert(path.clone(), digest, Some(bytes));
        }
        let wanted: BTreeSet<PathBuf> = before.wanted(&after).into_iter().collect();
        let mut changes = changes_between(&before, &after);
        let source = self.generations.directory(revision);
        for file in &mut changes.files {
            if !wanted.contains(&file.file) {
                continue;
            }
            let Some(entry) = entries.get(&file.file) else {
                continue;
            };
            let Ok(text) = read_recorded(&source, entry) else {
                continue;
            };
            let mut one_before = Side::new();
            one_before.insert(file.file.clone(), entry.digest, Some(&text));
            let mut one_after = Side::new();
            if let Some((bytes, _)) = files.get(&file.file) {
                one_after.insert(file.file.clone(), digest_of(bytes), Some(bytes));
            }
            if let Some(read) = changes_between(&one_before, &one_after).files.pop() {
                *file = read;
            }
        }
        Some(changes)
    }
}

/// The text of `changes` that a row keeps: its TOML form, or the form with the files alone where
/// that is past [`state::MAX_CHANGES_BYTES`]. Where long paths keep even that past it, the last
/// files go, one at a time, counted in `more`, so the row always fits and names the first files.
fn row_text(changes: Changes) -> Result<String, settings::error::ConfigError> {
    row_text_within(changes, state::MAX_CHANGES_BYTES)
}

/// [`row_text`] within `room` bytes.
fn row_text_within(changes: Changes, room: usize) -> Result<String, settings::error::ConfigError> {
    let text = changes.to_text()?;
    if text.len() <= room {
        return Ok(text);
    }
    let mut changes = changes.without_settings();
    loop {
        let text = changes.to_text()?;
        if text.len() <= room || changes.files.pop().is_none() {
            return Ok(text);
        }
        changes.more += 1;
    }
}

#[cfg(test)]
thread_local! {
    /// Whether the next write of the lists of a convert on this thread fails
    /// ([`fail_next_converted`]).
    static FAIL_CONVERTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Fail the next write of the lists of a convert on this thread, as a ledger that refuses it.
#[cfg(test)]
pub(super) fn fail_next_converted() {
    FAIL_CONVERTED.with(|fail| fail.set(true));
}

/// The paths of its set that a payload can have changed, where it builds its set on the files of
/// the running revision, which keep every other path as its record names it: the paths that the
/// payload names, and the `records.zone` of a checkpoint. `None` for a rollback, whose set is
/// another revision's.
pub(super) fn rewritten_paths(payload: &Payload) -> Option<BTreeSet<PathBuf>> {
    match payload {
        Payload::Rollback { .. } => None,
        Payload::Checkpoint { zone, .. } => Some(BTreeSet::from([Path::new(crate::ZONES_DIR)
            .join(zone.as_str())
            .join(settings::zones::RECORDS)])),
        payload => {
            let mut paths = BTreeSet::new();
            touched_paths(payload, &mut paths);
            Some(paths)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::Path;
    use tadoru_core::Revision;
    use tadoru_core::UnixSeconds;

    use tadoru_core::CommandState;

    use super::super::tests::{against, command, id, manager, replace, roots_of};
    use super::super::{CRASH_BEFORE, CrashBefore, Payload};
    use super::*;
    use settings::changes::{Change, FileChange};

    /// What the row of command `name` changed, or `None` where it says nothing.
    fn changed(manager: &ConfigManager, name: &str) -> Option<Changes> {
        let row = manager.control.get(&id(name)).unwrap().expect("a row");
        row.changes.map(|text| Changes::from_text(&text).unwrap())
    }

    /// The change of `file` in `changes`.
    fn file<'a>(changes: &'a Changes, file: &str) -> &'a FileChange {
        changes
            .files
            .iter()
            .find(|change| change.file == Path::new(file))
            .unwrap_or_else(|| panic!("{file} changed: {changes:?}"))
    }

    fn settings(names: &[&str]) -> Option<Vec<String>> {
        Some(names.iter().map(ToString::to_string).collect())
    }

    /// A manager whose revisions 1 and 2 set `max_retries` to 3 and then to 4.
    fn two_revisions() -> (tempfile::TempDir, ConfigManager) {
        let (dir, manager) = manager();
        manager
            .submit(
                command("c1", replace("server.toml", "max_retries = 3\n")),
                UnixSeconds::new(100),
            )
            .unwrap();
        manager
            .submit(
                command("c2", replace("server.toml", "max_retries = 4\n")),
                UnixSeconds::new(110),
            )
            .unwrap();
        (dir, manager)
    }

    /// The row of a `PUT` that changes `max_retries` and a comment names `server.toml` and
    /// `max_retries` alone. The first revision adds each file it holds.
    #[test]
    fn the_row_of_a_put_names_its_settings() {
        let (_dir, manager) = two_revisions();
        let first = changed(&manager, "c1").unwrap();
        assert_eq!(file(&first, "server.toml").change, Change::Added);
        let put = "# four tries\nmax_retries = 5\n";
        manager
            .submit(
                command("c3", replace("server.toml", put)),
                UnixSeconds::new(120),
            )
            .unwrap();
        let changes = changed(&manager, "c3").unwrap();
        assert_eq!(changes.files.len(), 1, "{changes:?}");
        let server = file(&changes, "server.toml");
        assert_eq!(server.change, Change::Replaced);
        assert_eq!(server.settings, settings(&["max_retries"]));
    }

    /// A refused change keeps what it tried: a value that the checks refuse names its setting,
    /// and a text that does not read names its file with no settings.
    #[test]
    fn a_refused_change_keeps_what_it_tried() {
        let (_dir, manager) = two_revisions();
        let refused = manager.submit(
            command("big", replace("server.toml", "max_retries = 900\n")),
            UnixSeconds::new(120),
        );
        assert!(refused.is_err(), "{refused:?}");
        let row = manager.control.get(&id("big")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
        let changes = changed(&manager, "big").unwrap();
        assert_eq!(
            file(&changes, "server.toml").settings,
            settings(&["max_retries"])
        );

        let broken = manager.submit(
            command("broken", replace("server.toml", "max_retries = [\n")),
            UnixSeconds::new(130),
        );
        assert!(broken.is_err(), "{broken:?}");
        let changes = changed(&manager, "broken").unwrap();
        let server = file(&changes, "server.toml");
        assert_eq!((server.change, &server.settings), (Change::Replaced, &None));
    }

    /// A refused `PUT` of `server.toml` with one key of 200 KiB keeps a short row: it names
    /// `server.toml`, counts the key it does not name, and stays far below the bound.
    #[test]
    fn a_huge_key_keeps_a_short_row() {
        let (_dir, manager) = two_revisions();
        let key = "k".repeat(200 * 1024);
        let put = format!("max_retries = 4\n{key} = 1\n");
        let refused = manager.submit(
            command("huge", replace("server.toml", &put)),
            UnixSeconds::new(120),
        );
        assert!(refused.is_err(), "{refused:?}");
        let row = manager.control.get(&id("huge")).unwrap().unwrap();
        let text = row.changes.unwrap();
        assert!(text.len() < 1024, "{} bytes", text.len());
        let changes = Changes::from_text(&text).unwrap();
        let server = file(&changes, "server.toml");
        assert_eq!(
            (&server.settings, server.more_settings),
            (&settings(&[]), 1)
        );
    }

    /// Names that fill the row past its bound leave it with the files alone, each still named.
    #[test]
    fn a_text_past_the_bound_keeps_the_files() {
        let name = "n".repeat(Changes::MAX_NAME_BYTES);
        let files = (0..Changes::MAX_FILES)
            .map(|i| FileChange {
                file: PathBuf::from(format!("zones/z{i:02}/zone.toml")),
                change: Change::Replaced,
                settings: Some(vec![name.clone(); Changes::MAX_SETTINGS]),
                more_settings: 3,
            })
            .collect();
        let changes = Changes { files, more: 2 };
        assert!(changes.to_text().unwrap().len() > state::MAX_CHANGES_BYTES);
        let text = row_text(changes.clone()).unwrap();
        assert!(
            text.len() <= state::MAX_CHANGES_BYTES,
            "{} bytes",
            text.len()
        );
        assert_eq!(
            Changes::from_text(&text).unwrap(),
            changes.without_settings()
        );
        let short = Changes::default();
        assert_eq!(row_text(short.clone()).unwrap(), short.to_text().unwrap());

        // Paths so long that the files alone are past the bound: the last ones go into `more`.
        let path = |i: usize| PathBuf::from(format!("{i:02}{}", "p".repeat(2000)));
        let files = (0..Changes::MAX_FILES)
            .map(|i| FileChange {
                file: path(i),
                change: Change::Added,
                settings: None,
                more_settings: 0,
            })
            .collect();
        let long = Changes { files, more: 2 };
        let text = row_text(long).unwrap();
        assert!(
            text.len() <= state::MAX_CHANGES_BYTES,
            "{} bytes",
            text.len()
        );
        let kept = Changes::from_text(&text).unwrap();
        assert!(!kept.files.is_empty() && kept.files.len() < Changes::MAX_FILES);
        assert_eq!(kept.files[0].file, path(0));
        assert_eq!(
            kept.files.len() as u64 + kept.more,
            Changes::MAX_FILES as u64 + 2
        );
    }

    /// Each kind of payload that builds on the running files takes the digests of the record for
    /// the paths that it does not name, and `write_changes` holds each answer to the hash of the
    /// whole set. A `Set`, an `Unset`, a batch that makes the files of a zone, a batch that
    /// deletes them, and an adoption each write a row. The PUT, the checkpoint and the rollback
    /// are the tests above.
    #[test]
    fn each_kind_gives_what_the_whole_set_gives() {
        let (_dir, manager) = two_revisions();
        let set = Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: "max_retries".into(),
            value: "6".into(),
        };
        let unset = Payload::Unset {
            path: PathBuf::from("server.toml"),
            setting: "max_retries".into(),
        };
        let create = Payload::CreateFile {
            path: PathBuf::from("zones/example-test/zone.toml"),
            content: super::super::tests::ZONE_META.into(),
        };
        let records = Payload::CreateFile {
            path: PathBuf::from("zones/example-test/records.zone"),
            content: super::super::tests::ZONE_RECORDS.into(),
        };
        let delete = |path: &str| Payload::DeleteFile {
            path: PathBuf::from(path),
        };
        let cases = [
            ("set", set),
            ("unset", unset),
            ("zone", Payload::Batch(vec![create, records])),
            (
                "gone",
                Payload::Batch(vec![
                    delete("zones/example-test/zone.toml"),
                    delete("zones/example-test/records.zone"),
                ]),
            ),
            ("adopt", Payload::Adopt),
        ];
        for (now, (name, payload)) in (200..).zip(cases) {
            manager
                .submit(command(name, payload), UnixSeconds::new(now))
                .unwrap();
            assert!(changed(&manager, name).is_some(), "{name}");
        }
        assert_eq!(
            file(&changed(&manager, "set").unwrap(), "server.toml").settings,
            settings(&["max_retries"])
        );
        let zone = changed(&manager, "zone").unwrap();
        assert_eq!(
            file(&zone, "zones/example-test/zone.toml").change,
            Change::Added
        );
        let gone = changed(&manager, "gone").unwrap();
        assert_eq!(
            file(&gone, "zones/example-test/records.zone").change,
            Change::Removed
        );
        assert_eq!(changed(&manager, "adopt").unwrap().files, Vec::new());
    }

    /// A change refused before it has a set of files, such as a stale `If-Match`, says nothing.
    #[test]
    fn a_stale_change_says_nothing() {
        let (_dir, manager) = two_revisions();
        let mut stale = command("stale", replace("server.toml", "max_retries = 6\n"));
        stale.revision = Some(against(&manager, 1));
        assert!(manager.submit(stale, UnixSeconds::new(120)).is_err());
        let row = manager.control.get(&id("stale")).unwrap().unwrap();
        assert_eq!((row.state, row.changes), (CommandState::Failed, None));
    }

    /// A rollback names the settings that it restores. Where a file of the running generation
    /// does not match its record, the rollback still applies, and that file names no settings.
    #[test]
    fn a_rollback_names_what_it_restores_and_needs_no_running_file() {
        let (_dir, manager) = two_revisions();
        let rollback = |name: &str, to: u64, now: i64| {
            manager
                .submit(
                    command(
                        name,
                        Payload::Rollback {
                            to: Revision::new(to),
                        },
                    ),
                    UnixSeconds::new(now),
                )
                .unwrap()
        };
        rollback("back", 1, 120);
        let changes = changed(&manager, "back").unwrap();
        assert_eq!(
            file(&changes, "server.toml").settings,
            settings(&["max_retries"])
        );

        let running = manager
            .generations
            .directory(Revision::new(3))
            .join("server.toml");
        std::fs::remove_file(&running).unwrap();
        std::fs::write(&running, "max_retries = 9\n").unwrap();
        let applied = rollback("over", 2, 130);
        assert_eq!(applied.revision, 4);
        let changes = changed(&manager, "over").unwrap();
        let server = file(&changes, "server.toml");
        assert_eq!((server.change, &server.settings), (Change::Replaced, &None));
    }

    /// A checkpoint names the `records.zone` that it writes, with no settings.
    #[test]
    fn a_checkpoint_names_its_records() {
        let (_dir, manager, _live) = crate::command::journal::updates::tests::serving();
        manager
            .zones()
            .submit_update(
                crate::command::journal::updates::tests::command(
                    "u1",
                    crate::command::journal::updates::tests::add("a", 1),
                ),
                UnixSeconds::new(200),
            )
            .unwrap();
        let zone = zone::ZoneId::new("example-test").unwrap();
        let made = manager
            .zones()
            .checkpoint(
                &zone,
                (
                    super::super::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(300),
            )
            .unwrap();
        let super::super::Checkpointed::Made(applied) = made else {
            panic!("a checkpoint is made: {made:?}");
        };
        let row = manager
            .control
            .by_revision(applied.revision)
            .unwrap()
            .unwrap();
        let changes = Changes::from_text(&row.changes.unwrap()).unwrap();
        let records = file(&changes, "zones/example-test/records.zone");
        assert_eq!(
            (records.change, &records.settings),
            (Change::Replaced, &None)
        );
    }

    /// A write of what a change changes that fails does not fail the change: it applies, and its
    /// row says nothing.
    #[cfg(debug_assertions)]
    #[test]
    fn a_failed_write_does_not_fail_the_change() {
        let (_dir, manager) = two_revisions();
        manager
            .control
            .lock_for_tests()
            .execute_batch(
                "CREATE TRIGGER no_changes BEFORE UPDATE OF changes ON commands
                 BEGIN SELECT RAISE(ABORT, 'a test refuses the write'); END;",
            )
            .unwrap();
        let applied = manager
            .submit(
                command("c3", replace("server.toml", "max_retries = 5\n")),
                UnixSeconds::new(120),
            )
            .unwrap();
        assert_eq!(
            manager.generations.current().unwrap(),
            Some(applied.revision)
        );
        assert_eq!(changed(&manager, "c3"), None);
    }

    /// A dry run writes nothing: no row, and so nothing that it changes.
    #[test]
    fn a_dry_run_writes_no_changes() {
        let (_dir, manager) = two_revisions();
        let check = command("check", replace("server.toml", "max_retries = 5\n"));
        assert!(
            manager
                .check(&check, false, UnixSeconds::new(120))
                .outcome
                .is_ok()
        );
        assert_eq!(manager.control.get(&id("check")).unwrap(), None);
        let rows = manager.control.revisions(None, 10).unwrap();
        assert_eq!(rows.len(), 2);
    }

    /// The row after a crash at `at` during the save of `max_retries = 5`, once a start recovers.
    fn after_a_crash(at: CrashBefore) -> state::Recorded {
        let (dir, manager) = two_revisions();
        CRASH_BEFORE.with(|crash| crash.set(Some(at)));
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            manager.submit(
                command("c3", replace("server.toml", "max_retries = 5\n")),
                UnixSeconds::new(120),
            )
        }));
        CRASH_BEFORE.with(|crash| crash.set(None));
        assert!(crashed.is_err(), "the crash came");
        drop(manager);
        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        manager.recover(UnixSeconds::new(200)).unwrap();
        manager.control.get(&id("c3")).unwrap().unwrap()
    }

    /// The row takes what the set changes once, after its checks. A crash before them leaves a row
    /// that says nothing. A crash after them, before the flip, leaves the row with what it changed,
    /// which the recovery keeps when it finishes it.
    #[test]
    fn a_crash_keeps_what_was_written_and_no_more() {
        for at in [CrashBefore::Changes, CrashBefore::Judge] {
            let before = after_a_crash(at);
            assert_eq!((before.state, before.changes), (CommandState::Failed, None));
        }
        for at in [CrashBefore::Rows, CrashBefore::Flip] {
            let row = after_a_crash(at);
            let changes = Changes::from_text(row.changes.as_deref().unwrap()).unwrap();
            assert_eq!(
                file(&changes, "server.toml").settings,
                settings(&["max_retries"])
            );
            assert_eq!(row.state, CommandState::Activated, "{at:?}");
        }
    }
}
