//! The zone of the active revision at its head, for `tadoru zone export` with the server stopped.

use crate::command::journal::updates::ReadFor;
use crate::command::zone_files::thaw::{ONCE_APPENDED, ThawWaits};
use crate::command::{CommandError, ConfigManager, KeyFileFault, KeyFiles};
use crate::generation::Generations;
use settings::error::ConfigError;

/// Zone `id` of the active revision at its head, as `tadoru zone export` reads it with no server
/// ([`zone_at_head`]).
#[derive(Debug)]
pub struct ZoneAtHead {
    /// The revision that the pointer of the generations names.
    pub revision: tadoru_core::Revision,
    /// The zone at its head, or `None` where the revision holds no file of it.
    pub zone: Option<zone::Zone>,
    /// The last transaction of the journal that the zone holds, where its journal replayed past
    /// its files. `None` where the files are the head.
    pub replayed_to: Option<u64>,
    /// Why the zone is at its files though it has a journal, where nothing places the files
    /// against the journal. The start serves the files then too.
    pub at_files: Option<String>,
    /// The freeze that stands, where the journal ends in one. A freeze makes a checkpoint first,
    /// so the head of a frozen zone is the zone at the freeze: the files of its revision with the
    /// freeze replayed, which changes no record. An edit of its files in the config root is no
    /// part of it until the thaw.
    pub frozen: Option<zone::journal::Frozen>,
    /// Whether the journal ends in a torn append, whatever the zone serves. The read stops before
    /// it, and nothing here cuts it.
    pub torn: bool,
}

/// Zone `id` of the active revision at its head, with its journal applied, for `tadoru zone
/// export` with no server. `lock` is the lock of the state root, which the caller holds, so no
/// append, no command and no restore lands while this reads. `open` opens the key files, which are
/// read only where a thaw waits. `None` where the state root has adopted nothing.
///
/// It writes no page of a database. The ledger is the part `control` of `state.sqlite`, read alone
/// ([`state::ControlStore::open_read_only`]), which can leave its `-shm` and an empty `-wal`: a
/// missing database is refused and stays missing, a log that only a writer recovers is refused, a
/// log that a reader reads is read, and an older schema and a ledger that the check of a start
/// refuses are refused. The zone is what the next start serves, read as the check of a generation
/// reads it:
///
/// - A command that the last run left unfinished, and a thaw that the running revision commits
///   and its journal does not hold, are decided by the next start, so they are refused here with
///   that advice.
/// - The whole revision is held to its record, as the start holds it, and the snapshot of the
///   start is built from it.
/// - Each journal is replayed onto its zone with no write (`ReadFor::Generation`), and the rules
///   of the set and the checks across the files run on the result, as at the start
///   (`ConfigManager::replay_journals_as`). A zone that the start stops, for its journal or for
///   the set, is refused with the reason.
///
/// Three writes of the start are left out. A torn append is not cut: the read stops before it,
/// and [`ZoneAtHead::torn`] says so. A header cut short is not moved aside. And no head is set.
pub fn zone_at_head(
    roots: &crate::Roots,
    id: &zone::ZoneId,
    lock: &state::Owner,
    open: impl Fn() -> Result<Box<dyn KeyFiles>, KeyFileFault> + Send + Sync + 'static,
) -> Result<Option<ZoneAtHead>, CommandError> {
    let words = ("the zone at its head is", "export");
    let Some((manager, revision)) = opened_to_read(roots, lock, words, open)? else {
        return Ok(None);
    };
    let state_root = &roots.state.path;
    manager.verified_base(revision)?;
    let unserved = manager.snapshot_of(revision)?;
    let (snapshot, replayed) = manager.replay_journals_as(unserved, ReadFor::Generation)?;
    let path = state_root
        .join(crate::ZONES_DIR)
        .join(id.as_str())
        .join(zone_store::journal::FILE);
    if let Some((_, reason)) = replayed.stopped.iter().find(|(stopped, _)| stopped == id) {
        return Err(CommandError::Invalid(ConfigError::invalid(
            &path,
            "journal",
            format!(
                "stops the zone, as the start would stop it, so the records of the zone at its \
                 head are not known: {reason}"
            ),
        )));
    }
    // The extent keeps nothing of the frames. Its sequence differs from the base exactly where a
    // frame was read, because a frame reads only after the sequence before it.
    // Through held directories, as the replay above read it, so nothing at the place waits.
    let reading = zone_store::journal::held::read(state_root, id)
        .ok()
        .flatten()
        .and_then(|bytes| zone::journal::extent(&bytes).ok());
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == id && zone.origin() == zone::Origin::Operator)
        .cloned();
    let replayed_to = replayed
        .replayed
        .iter()
        .any(|(replayed, _)| replayed == id)
        .then(|| {
            reading
                .as_ref()
                .filter(|reading| reading.sequence != reading.header.base)
                .map(|reading| reading.sequence)
        })
        .flatten();
    Ok(Some(ZoneAtHead {
        revision,
        zone,
        replayed_to,
        at_files: replayed
            .at_files
            .iter()
            .find(|(at, _)| at == id)
            .map(|(_, reason)| reason.clone()),
        frozen: replayed
            .frozen
            .iter()
            .find(|(frozen, _)| frozen == id)
            .map(|(_, frozen)| *frozen),
        torn: reading
            .as_ref()
            .is_some_and(|reading| matches!(reading.end, zone::journal::End::Short { .. })),
    }))
}

/// A manager that only reads the state root of `roots`, with no server and under `lock`, and the
/// revision that the pointer names. `None` where the state root has adopted nothing. The ledger opens
/// to read alone, so nothing is migrated, and no directory of an interrupted stage is swept.
/// `unknown` and `then` are the words of a refusal: what is not known yet, and what a person does after
/// a start. `open` opens the key files, which say whether a start appends a thaw that waits.
///
/// # Errors
///
/// A ledger that does not open to read alone, such as one of an older schema, and what the next start
/// decides: a command that the last run left unfinished, and a thaw that waits.
pub(in crate::command) fn opened_to_read(
    roots: &crate::Roots,
    lock: &state::Owner,
    (unknown, then): (&str, &str),
    open: impl Fn() -> Result<Box<dyn KeyFiles>, KeyFileFault> + Send + Sync + 'static,
) -> Result<Option<(ConfigManager, tadoru_core::Revision)>, CommandError> {
    let _ = lock;
    let state_root = &roots.state.path;
    let generations = Generations::new(state_root);
    let Some(revision) = generations.current().map_err(CommandError::Invalid)? else {
        return Ok(None);
    };
    let store = state::ControlStore::open_read_only(state_root)?;
    let manager = ConfigManager::of_store(roots, generations, store);
    let manager = crate::command::with_key_files(manager, open);
    let refused = |problem: String| {
        let file = state_root.join(state::STATE_FILE);
        CommandError::Invalid(ConfigError::invalid(&file, "commands", problem))
    };
    let next_start = |what: String, advice: &str| {
        refused(format!(
            "{what}, which the next start decides, so {unknown} not known yet. Start the server \
             once, then {then}{advice}"
        ))
    };
    if let Some(command) = manager.control.unfinished()?.first() {
        let what = format!(
            "command {} of the last run is {}",
            command.id, command.state
        );
        return Err(next_start(what, &manager.settle_advice(&command.id)?));
    }
    match manager.thaw_waits()? {
        None => Ok(Some((manager, revision))),
        Some(ThawWaits {
            left: Some(left), ..
        }) => Err(refused(format!("{left}. {ONCE_APPENDED}, then {then}"))),
        Some(ThawWaits { zone, why, .. }) => Err(next_start(format!("{why} of zone {zone}"), "")),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    #[cfg(debug_assertions)]
    use std::path::Path;
    use std::path::PathBuf;
    use tadoru_core::UnixSeconds;

    use super::*;
    use crate::command::journal::updates::tests::{
        add_host, generation, generation_of_files, serving, thaw_not_appended, update,
    };
    #[cfg(debug_assertions)]
    use crate::command::journal::updates::tests::{journal, note};
    use crate::command::signing::lost::tests::Keys;
    use crate::command::tests::{ZONE_RECORDS, roots_of};

    fn state_of(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("state")
    }

    fn ours() -> zone::ZoneId {
        zone::ZoneId::new("example-test").unwrap()
    }

    fn holds_new(zone: &zone::Zone) -> bool {
        let name = dns_proto::Name::from_text("new.example.test").unwrap();
        zone.holds().any(|record| record.name == name)
    }

    /// `example.test` of [`serving`] with one update applied, which adds `new.example.test`, and
    /// the manager closed, as a server that stopped leaves it. Gives the path of the journal.
    fn updated() -> (tempfile::TempDir, PathBuf) {
        let (dir, manager, _live) = serving();
        let update = crate::command::journal::updates::tests::command("u1", add_host());
        manager
            .zones()
            .submit_update(update, UnixSeconds::new(200))
            .unwrap();
        drop(manager);
        let journal = state_of(&dir)
            .join("zones/example-test")
            .join(zone_store::journal::FILE);
        (dir, journal)
    }

    /// Zone `id` at its head under the lock of the state root of `dir`, as the command line
    /// reads it with no server.
    fn at_head(
        dir: &tempfile::TempDir,
        id: &zone::ZoneId,
    ) -> Result<Option<ZoneAtHead>, CommandError> {
        let lock = state::owner::testing::take(&state_of(dir)).unwrap();
        zone_at_head(&roots_of(dir), id, &lock, Keys::default().opener())
    }

    /// With no server, the export is the zone at its head: the update that the journal holds is
    /// in it, and the files of the revision alone do not hold it.
    #[test]
    fn the_export_applies_the_journal() {
        let (dir, _journal) = updated();
        let generations = Generations::new(&state_of(&dir));
        let revision = generations.current().unwrap().unwrap();
        let records = generations
            .directory(revision)
            .join("zones/example-test/records.zone");
        let files = std::fs::read_to_string(records).unwrap();
        assert!(!files.contains("new"), "the files hold the update");
        let head = at_head(&dir, &ours()).unwrap().unwrap();
        assert!(
            holds_new(head.zone.as_ref().unwrap()),
            "the head lacks the update"
        );
        assert_eq!(head.replayed_to, Some(1));
        assert_eq!((head.at_files, head.frozen, head.torn), (None, None, false));
        let absent = zone::ZoneId::new("absent-test").unwrap();
        assert!(at_head(&dir, &absent).unwrap().unwrap().zone.is_none());
    }

    /// A zone that the start stops for its journal is refused with the reason: a journal that is
    /// damaged after its last whole transaction, and a journal that is lost while the ledger
    /// records it in place.
    #[test]
    fn a_zone_stopped_for_its_journal_is_refused() {
        let (dir, journal) = updated();
        let whole = std::fs::read(&journal).unwrap();
        let mut damaged = whole.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 0xff;
        std::fs::write(&journal, &damaged).unwrap();
        let refused = at_head(&dir, &ours()).expect_err("damaged");
        assert!(refused.to_string().contains("stops the zone"), "{refused}");
        assert!(refused.to_string().contains("damaged"), "{refused}");
        std::fs::remove_file(&journal).unwrap();
        let refused = at_head(&dir, &ours()).expect_err("lost");
        assert!(refused.to_string().contains("lost"), "{refused}");
    }

    /// A torn append is not cut: the export stops before it, says so, and leaves the journal as
    /// it was, for the next start to cut.
    #[test]
    fn a_torn_append_is_read_past_and_not_cut() {
        let (dir, journal) = updated();
        let mut torn = std::fs::read(&journal).unwrap();
        torn.extend_from_slice(&[0, 0]);
        std::fs::write(&journal, &torn).unwrap();
        let head = at_head(&dir, &ours()).unwrap().unwrap();
        assert!(head.torn, "the torn append is not named");
        assert!(holds_new(head.zone.as_ref().unwrap()));
        assert_eq!(head.replayed_to, Some(1));
        assert_eq!(
            std::fs::read(&journal).unwrap(),
            torn,
            "the export cut the journal"
        );
    }

    /// A frozen zone exports its head, which is the zone at the freeze, and names the freeze.
    #[test]
    fn a_frozen_zone_exports_the_zone_at_its_freeze() {
        let (dir, manager, _live) = serving();
        let update = crate::command::journal::updates::tests::command("u1", add_host());
        manager
            .zones()
            .submit_update(update, UnixSeconds::new(200))
            .unwrap();
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let crate::command::Freeze::Made(frozen) = manager
            .zones()
            .freeze(
                &ours(),
                crate::command::tests::id("freeze-1"),
                (
                    origin,
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(300),
            )
            .unwrap()
        else {
            panic!("a freeze is made");
        };
        drop(manager);
        let head = at_head(&dir, &ours()).unwrap().unwrap();
        assert!(holds_new(head.zone.as_ref().unwrap()));
        assert_eq!(head.frozen, Some(frozen));
        assert_eq!(head.replayed_to, Some(frozen.sequence));
    }

    /// One entry as [`tree`] keeps it: its path, its bytes, its size, its mode, its owner and its
    /// two times of change.
    #[cfg(debug_assertions)]
    type Entry = (PathBuf, Vec<u8>, u64, u32, u32, i64, i64);

    /// Every entry under `dir`, by its path, with its bytes, its size, its mode, its owner and its
    /// times of change, which a read must leave as they were. The time of the last read is left
    /// out.
    #[cfg(debug_assertions)]
    fn tree(dir: &Path) -> Vec<Entry> {
        use std::os::unix::fs::MetadataExt as _;
        let mut all = Vec::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(at) = todo.pop() {
            for entry in std::fs::read_dir(&at).unwrap() {
                let path = entry.unwrap().path();
                let metadata = std::fs::symlink_metadata(&path).unwrap();
                if metadata.is_dir() {
                    todo.push(path.clone());
                }
                let bytes = match metadata.is_file() {
                    true => std::fs::read(&path).unwrap(),
                    false => Vec::new(),
                };
                all.push((
                    path,
                    bytes,
                    metadata.len(),
                    metadata.mode(),
                    metadata.uid(),
                    metadata.mtime() * 1_000_000_000 + metadata.mtime_nsec(),
                    metadata.ctime() * 1_000_000_000 + metadata.ctime_nsec(),
                ));
            }
        }
        all.sort();
        all
    }

    /// The entries of `entries` that a read of the ledger holds: all but the `-shm` of the state
    /// file and an empty `-wal`. Beside a file in write-ahead logging, SQLite can make those two,
    /// or build the `-shm` of a log whose index is gone, and leave them.
    #[cfg(debug_assertions)]
    fn held_by_a_read(entries: Vec<Entry>) -> Vec<Entry> {
        let wal = format!("{}-wal", state::STATE_FILE);
        let shm = format!("{}-shm", state::STATE_FILE);
        entries
            .into_iter()
            .filter(|entry| {
                let name = entry.0.file_name().and_then(|name| name.to_str());
                name != Some(shm.as_str()) && !(name == Some(wal.as_str()) && entry.2 == 0)
            })
            .collect()
    }

    /// Zone `id` at its head, with the state root of `dir` held to every entry before and after,
    /// less what [`held_by_a_read`] leaves out: the export writes nothing and makes nothing,
    /// whether it reads or refuses. The lock is taken once before, so its file is there.
    #[cfg(debug_assertions)]
    fn at_head_untouched(
        dir: &tempfile::TempDir,
        id: &zone::ZoneId,
    ) -> Result<Option<ZoneAtHead>, CommandError> {
        drop(state::owner::testing::take(&state_of(dir)).unwrap());
        let before = held_by_a_read(tree(&state_of(dir)));
        let read = at_head(dir, id);
        assert_eq!(
            held_by_a_read(tree(&state_of(dir))),
            before,
            "the export changed the state root"
        );
        read
    }

    /// With no server, the export writes no entry of the state root: over a zone with a journal,
    /// over an older schema of the ledger, over a log that a crash left, which it reads, over a
    /// ledger that the check of a start refuses, which it refuses too, and where the state file is
    /// missing, which stays missing. Break: no check of the ledger in its read alone, and the
    /// export of the renamed table goes on to a read that fails with no part named.
    #[cfg(debug_assertions)]
    #[test]
    fn the_export_with_no_server_writes_nothing() {
        let (dir, _journal) = updated();
        assert!(at_head_untouched(&dir, &ours()).is_ok());

        let (dir, _journal) = updated();
        state::ControlStore::open(&state_of(&dir))
            .unwrap()
            .lock_for_tests()
            .execute_batch("UPDATE schema_parts SET version = version - 1 WHERE part = 'control'")
            .unwrap();
        let refused = at_head_untouched(&dir, &ours()).expect_err("an older schema");
        assert!(
            refused.to_string().contains("Restart the server"),
            "{refused}"
        );

        let (dir, _journal) = updated();
        let control = state_of(&dir).join(state::STATE_FILE);
        let kept = tempfile::tempdir().unwrap();
        {
            let store = state::ControlStore::open(&state_of(&dir)).unwrap();
            let held = store.lock_for_tests();
            held.execute_batch("PRAGMA wal_autocheckpoint = 0; UPDATE commands SET summary = 'x'")
                .unwrap();
            for side in ["", "-wal"] {
                std::fs::copy(
                    format!("{}{side}", control.display()),
                    kept.path().join(format!("control{side}")),
                )
                .unwrap();
            }
        }
        for side in ["", "-wal"] {
            std::fs::copy(
                kept.path().join(format!("control{side}")),
                format!("{}{side}", control.display()),
            )
            .unwrap();
        }
        // The read takes the rows of a log that a crash left, where SQLite builds its index.
        at_head_untouched(&dir, &ours()).expect("a log that a crash left");

        // A ledger that the check of a start refuses, a table renamed away, is no read either.
        let (dir, _journal) = updated();
        rusqlite::Connection::open(state_of(&dir).join(state::STATE_FILE))
            .unwrap()
            .execute_batch("ALTER TABLE journals RENAME TO journals_gone")
            .unwrap();
        let refused = at_head_untouched(&dir, &ours()).expect_err("a damaged ledger");
        assert!(
            refused
                .to_string()
                .contains("row of the part control holds"),
            "{refused}"
        );

        let (dir, _journal) = updated();
        std::fs::remove_file(state_of(&dir).join(state::STATE_FILE)).unwrap();
        let refused = at_head_untouched(&dir, &ours()).expect_err("no state file");
        assert!(refused.to_string().contains("does not exist"), "{refused}");
        assert!(!state_of(&dir).join(state::STATE_FILE).exists());
    }

    /// A command that the last run left staged, before its pointer moved, is decided by the next
    /// start, so the export refuses with that advice. So does a thaw that the running revision
    /// commits and its journal does not hold.
    #[test]
    fn what_the_next_start_decides_is_refused() {
        let (dir, _journal) = updated();
        {
            let store = state::ControlStore::open(&state_of(&dir)).unwrap();
            let id = crate::command::tests::id("left");
            let origin = tadoru_core::ChangeOrigin::Api {
                user: "operator".into(),
            };
            store
                .record(
                    &id,
                    &origin,
                    &tadoru_core::Acting::server(),
                    "left staged",
                    UnixSeconds::new(300),
                )
                .unwrap();
            store.stage(&id, b"a generation").unwrap();
        }
        let refused = at_head(&dir, &ours()).expect_err("a staged command");
        assert!(
            refused.to_string().contains("the next start decides"),
            "{refused}"
        );
        let (dir, _frozen) = thaw_not_appended();
        let refused = at_head(&dir, &ours()).expect_err("a thaw that waits");
        assert!(
            refused.to_string().contains("the next start decides"),
            "{refused}"
        );
        assert!(refused.to_string().contains("thaw"), "{refused}");
    }

    /// A replay that breaks a check across the files is refused, as the start stops the zone for
    /// it: a forward that a build before the replay let in, after an update removed its cut.
    #[test]
    fn a_replay_that_the_set_refuses_is_refused() {
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        let delegated =
            format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
        generation(
            &manager,
            "cut",
            crate::command::tests::replace("zones/example-test/records.zone", &delegated),
            150,
        );
        let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
        manager
            .zones()
            .submit_update(
                crate::command::journal::updates::tests::command("u1", delete),
                UnixSeconds::new(200),
            )
            .unwrap();
        let forward = crate::command::tests::replace(
            "server.toml",
            "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
        );
        generation_of_files(&manager, "forward", forward, 280);
        drop(manager);
        let refused = at_head(&dir, &ours()).expect_err("the start stops the zone");
        assert!(
            refused.to_string().contains("across the files"),
            "{refused}"
        );
    }

    /// A torn append is named whatever the zone serves, a zone at its files included.
    #[cfg(debug_assertions)]
    #[test]
    fn a_torn_append_is_named_at_the_files_too() {
        let (dir, manager, _live) = serving();
        let header = zone::journal::Header {
            zone: ours(),
            id: zone_store::journal::new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        zone_store::journal::Journal::create(&state_of(&dir).join(crate::ZONES_DIR), &header)
            .unwrap();
        // The lost table makes the zone fall back to its files, and the schema stays as the
        // part holds it, so the export after it passes the check of the ledger.
        let lost = manager.control.lose_table_for_tests("journal_highest");
        generation_of_files(&manager, "note", note(), 250);
        drop(lost);
        drop(manager);
        let mut torn = std::fs::read(journal(&dir)).unwrap();
        torn.extend_from_slice(&[0, 0]);
        std::fs::write(journal(&dir), &torn).unwrap();
        let head = at_head(&dir, &ours()).unwrap().unwrap();
        assert!(head.at_files.is_some(), "the zone is at its files");
        assert!(head.torn, "the torn append of a zone at its files");
    }
}
