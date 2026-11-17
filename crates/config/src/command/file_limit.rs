//! The count of a new set and the record of a generation agree with what the ledger holds: task 10e
//! of `11-console-parity/02-allow-and-block-lists.md` (decisions 645, 680 and 681, reviews FL-P-001
//! to FL-P-006). A new set holds [`MAX_FILES`], a set that a build before it left with more keeps its
//! count or shrinks, and a record past `state::MAX_GENERATION_BYTES` is refused before the stage, by
//! a dry run and a save alike.

use std::path::{Path, PathBuf};

use super::tests::{command, manager, roots_of};
use super::*;
use crate::generation::{
    JournalMark, Marks, MoveRecord, ThawRecord, ZoneMarks, admit_record, manifest_of, record_bound,
};

/// The path of a note of a test. A list file that no source names, which the server carries and
/// does not read: a stage links it to the file of the generation before it rather than copy it, so
/// a generation of thousands of them costs no write of each.
fn note(prefix: &str, at: usize) -> PathBuf {
    PathBuf::from(format!("blocklists/{prefix}{at:05}.txt"))
}

/// Each note from `from` to `to`, made by one command.
fn notes(prefix: &str, from: usize, to: usize) -> Payload {
    Payload::Batch(
        (from..to)
            .map(|at| Payload::CreateFile {
                path: note(prefix, at),
                content: "x\n".into(),
            })
            .collect(),
    )
}

/// The count of files that the running generation of `manager` records.
fn running_count(manager: &ConfigManager) -> usize {
    let revision = manager
        .generations
        .current()
        .unwrap()
        .expect("a revision runs");
    manager
        .recorded_generation(revision)
        .unwrap()
        .expect("its record reads")
        .manifest
        .len()
}

/// Make the running set of `manager` hold `total` files with notes, as a build before task 10e
/// could, and give its revision.
fn older_set_of(manager: &ConfigManager, total: usize, prefix: &str) -> u64 {
    admit_any_count_for_tests(true);
    if manager.generations.current().unwrap().is_none() {
        manager
            .submit(
                command(&format!("{prefix}-first"), notes(prefix, 0, 1)),
                100,
            )
            .unwrap();
    }
    let have = running_count(manager);
    let applied = manager
        .submit(
            command(
                &format!("{prefix}-older"),
                notes(prefix, 1, 1 + total - have),
            ),
            110,
        )
        .unwrap();
    admit_any_count_for_tests(false);
    assert_eq!(running_count(manager), total);
    applied.revision
}

/// The words of a refusal that must be a configuration that does not validate.
fn invalid(error: CommandError) -> String {
    match error {
        CommandError::Invalid(inner) => inner.to_string(),
        other => panic!("a refusal of the set, not {other:?}"),
    }
}

/// FL-P-001. A start of a server that an older build left with 2,500 files builds its snapshot and
/// opens again. Break: `validate` with the count of a new set, and the snapshot is refused.
#[test]
fn an_older_set_past_the_count_still_starts() {
    let (dir, manager) = manager();
    let revision = older_set_of(&manager, 2_500, "s");
    manager.snapshot_of(revision).expect("the start reads it");
    drop(manager);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    manager.recover(200).unwrap();
    assert_eq!(manager.generations.current().unwrap(), Some(revision));
    manager
        .snapshot_of(revision)
        .expect("and again after a stop");
}

/// FL-P-001. A record of 2,500 files that an older build left staged, with a stop before its flip,
/// is finished by the recovery of this build. Break: the recovery with the count of a new set.
#[test]
fn an_older_staged_record_past_the_count_is_finished() {
    let (dir, manager) = manager();
    older_set_of(&manager, 1_000, "r");
    admit_any_count_for_tests(true);
    CRASH_BEFORE.with(|crash| crash.set(Some(CrashBefore::Flip)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(command("r-crash", notes("r", 1_000, 2_500)), 120)
    }));
    CRASH_BEFORE.with(|crash| crash.set(None));
    admit_any_count_for_tests(false);
    assert!(crashed.is_err(), "the crash came");
    drop(manager);

    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let recovered = manager.recover(200).unwrap();
    assert_eq!(recovered.finished.len(), 1, "{recovered:?}");
    assert_eq!(running_count(&manager), 2_500);
}

/// A new set holds `MAX_FILES` files and no more, in a save and in its dry run.
#[test]
fn a_new_set_holds_the_count_and_no_more() {
    let (_dir, manager) = manager();
    manager
        .submit(command("first", notes("a", 0, 1)), 100)
        .unwrap();
    let have = running_count(&manager);
    manager
        .submit(command("full", notes("a", 1, 1 + MAX_FILES - have)), 110)
        .unwrap();
    assert_eq!(running_count(&manager), MAX_FILES);

    let one_more = command("one-more", notes("b", 0, 1));
    let words = "would hold 2001 files, and a configuration holds 2000 at most";
    let checked = manager.check(&one_more, false, 120).outcome.unwrap_err();
    assert!(invalid(checked).ends_with(words));
    let saved = manager.submit(one_more, 120).unwrap_err();
    assert!(invalid(saved).ends_with(words));
    assert_eq!(running_count(&manager), MAX_FILES);
}

/// FL-P-003 and decision 681 (b). A server that an older build left with 2,500 files keeps its
/// count: an edit by hand and a checkpoint of a zone pass, and a growth to 2,501 is refused. A pass
/// of the watcher that removes five notes takes each one out with a command of its own, and a
/// change that removes 495 more brings the set down to 2,000, each step under the bound of its
/// record. `record_bound` of the parts of each record is never below the record that the ledger
/// holds, and at most 32 bytes past it. Then the count of a new set holds again. Break: no room for a
/// larger set that keeps its count or shrinks, and the edit, the checkpoint and the first deletion
/// are refused. Break: the nonce of the bound at its shortest, and the bound falls below a record.
#[test]
fn an_older_set_keeps_its_count_or_shrinks_and_never_grows() {
    let (dir, manager, _live) = super::updates::tests::serving();
    older_set_of(&manager, 2_500, "k");

    manager
        .submit(
            command(
                "edit",
                super::tests::replace("blocklists/k00001.txt", "y\n"),
            ),
            200,
        )
        .expect("an edit keeps the count");
    manager
        .submit_update(
            super::updates::tests::command("u1", super::updates::tests::add("h1", 1)),
            210,
        )
        .unwrap();
    match manager.checkpoint(
        &zone::ZoneId::new("example-test").unwrap(),
        super::tests::by_hand(),
        220,
    ) {
        Ok(Checkpointed::Made(_)) => {}
        other => panic!("a checkpoint is made at 2,500 files: {other:?}"),
    }
    assert_eq!(running_count(&manager), 2_500);

    let grown = manager
        .submit(command("grow", notes("g", 0, 1)), 230)
        .unwrap_err();
    assert!(invalid(grown).ends_with(
        "would hold 2501 files, and a configuration holds 2000 at most. The 2500 files that \
             run now can keep their count or shrink: remove files until fewer than 2000 are left"
    ));

    let config = &roots_of(&dir).config.path;
    for at in 1..=5 {
        std::fs::remove_file(config.join(note("k", at))).unwrap();
    }
    let manager = Arc::new(manager);
    let reconciled = crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(300)
        .unwrap();
    assert!(reconciled.refused.is_empty(), "{:?}", reconciled.refused);
    assert_eq!(reconciled.applied.len(), 5, "a command for each deletion");
    assert_eq!(running_count(&manager), 2_495);
    let rest = Payload::Batch(
        (6..=500)
            .map(|at| Payload::DeleteFile {
                path: note("k", at),
            })
            .collect(),
    );
    let down = manager.submit(command("down", rest), 310).unwrap();
    assert_eq!(running_count(&manager), 2_000);
    let again = manager
        .submit(command("again", notes("g", 0, 1)), 320)
        .unwrap_err();
    assert!(
        invalid(again).ends_with("would hold 2001 files, and a configuration holds 2000 at most")
    );
    let rows = manager.control.revisions(None, 1_000).unwrap();
    let steps = reconciled.applied.iter().map(|(_, revision)| revision);
    for revision in steps.chain([&down.revision]) {
        let row = rows
            .iter()
            .find(|row| row.revision == Some(*revision))
            .expect("the row of each step");
        let stored = row.generation.as_ref().expect("a record");
        let record = ConfigGeneration::from_bytes(stored).unwrap();
        let marks = Marks {
            zones: record.journals,
            unmarked: record.unmarked,
            thaws: record.thaws,
            moves: record.moves,
        };
        let bound = record_bound(
            record.revision,
            record.parent_revision,
            record.manifest,
            &record.deletions,
            &marks,
        )
        .unwrap();
        assert!(
            (stored.len()..=stored.len() + 32).contains(&bound),
            "{bound} against {}",
            stored.len()
        );
    }
}

/// FL-A-001 and decision 696. A rollback has the room of any command: from 2,600 files to a target
/// of 2,500 it passes, and from 1,000 files to that target it is refused, because the set would
/// grow. Break: the strict rollback of decision 683, and the first rollback is refused.
#[test]
fn a_rollback_keeps_the_room_of_a_command_and_never_grows() {
    let (_dir, manager) = manager();
    let target = older_set_of(&manager, 2_500, "o");
    older_set_of(&manager, 2_600, "p");
    manager
        .submit(command("back", Payload::Rollback { to: target }), 300)
        .expect("a rollback that shrinks the set");
    assert_eq!(running_count(&manager), 2_500);

    let down = Payload::Batch(
        (1..=1_500)
            .map(|at| Payload::DeleteFile {
                path: note("o", at),
            })
            .collect(),
    );
    manager.submit(command("down", down), 310).unwrap();
    assert_eq!(running_count(&manager), 1_000);
    let refused = manager
        .submit(command("grow", Payload::Rollback { to: target }), 320)
        .unwrap_err();
    assert!(invalid(refused).ends_with(&format!(
        "revision {target} holds 2500 files, more than the files that run now, and a \
         configuration holds 2000 at most, so a rollback cannot put it back"
    )));
    assert_eq!(running_count(&manager), 1_000);
}

/// FL-A-001. A server that an older build left with 2,500 files, whose running directory is
/// damaged, refuses an edit, and a rollback to an earlier revision of as many files is the way
/// out: the count of the running set comes from its record in the ledger, not from the directory.
/// Then the server starts. Break: the strict rollback of decision 683, and the rollback is refused.
#[test]
fn a_rollback_is_the_way_out_of_a_damaged_set_past_the_count() {
    let (dir, manager) = manager();
    let target = older_set_of(&manager, 2_500, "d");
    let edited = manager
        .submit(
            command(
                "edit",
                super::tests::replace("blocklists/d00001.txt", "y\n"),
            ),
            200,
        )
        .unwrap()
        .revision;
    let directory = roots_of(&dir)
        .state
        .path
        .join(crate::generation::DIRECTORY)
        .join(edited.to_string());
    std::fs::write(directory.join(crate::node::FILE), "# damaged\n").unwrap();
    manager
        .submit(
            command(
                "refused",
                super::tests::replace("blocklists/d00002.txt", "z\n"),
            ),
            210,
        )
        .expect_err("an edit over a damaged generation");

    let back = manager
        .submit(command("back", Payload::Rollback { to: target }), 220)
        .expect("the way out")
        .revision;
    assert_eq!(running_count(&manager), 2_500);
    drop(manager);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    manager.recover(300).unwrap();
    assert_eq!(manager.generations.current().unwrap(), Some(back));
    manager.snapshot_of(back).expect("the start reads it");
}

/// FL-P-006. The ledger's bound holds a record of exactly its size, and refuses one byte more.
/// Break: `>=` in place of `>`.
#[test]
fn the_record_holds_its_bound_and_not_a_byte_more() {
    let store = Path::new("state/generations");
    admit_record(store, state::MAX_GENERATION_BYTES).expect("at the bound");
    let error = admit_record(store, state::MAX_GENERATION_BYTES + 1).unwrap_err();
    assert_eq!(
        error.to_string(),
        "state/generations, setting generation: would need a record of up to 1048577 bytes, and \
         the ledger records 1048576 for one revision at most. Hold fewer files, or give the files \
         that the server does not read shorter paths"
    );
}

/// A name of four parts, each of 245 control characters and a five-digit number. TOML writes six
/// bytes for each control character.
fn escaped_path(at: usize) -> PathBuf {
    let part = |n: usize| {
        let mut text: String = std::iter::repeat_n('\u{1}', 245).collect();
        text.push_str(&format!("{n:05}"));
        text
    };
    [part(0), part(1), part(2), part(at)].iter().collect()
}

/// The bound of the record of `files` with `deletions`, as the next save of `manager` stages them
/// with no marks.
fn bound_of(manager: &ConfigManager, files: &FileSet, deletions: &[PathBuf]) -> usize {
    let current = manager.generations.current().unwrap();
    let next = manager.control.next_revision().unwrap();
    record_bound(
        next,
        current,
        manifest_of(files),
        deletions,
        &Marks::default(),
    )
    .unwrap()
}

/// FL-P-004, FL-P-005 and FL-P-006. 200 files under names that TOML escapes need a record past
/// the bound of the ledger. A dry run and a save of the same change refuse it with the same words:
/// the dry run writes nothing, and the save leaves no directory, the same pointer and a failed row.
/// Break: no check of the record in the judgment, and the dry run passes.
#[test]
fn a_record_past_the_bound_is_refused_by_a_dry_run_and_a_save_alike() {
    let (dir, manager) = manager();
    manager
        .submit(command("first", notes("a", 0, 1)), 100)
        .unwrap();
    let before = manager.generations.current().unwrap();
    let payload = Payload::Batch(
        (0..200)
            .map(|at| Payload::CreateFile {
                path: escaped_path(at),
                content: "x\n".into(),
            })
            .collect(),
    );
    let mut files = manager.files_of(before.unwrap()).unwrap();
    for at in 0..200 {
        files.insert(escaped_path(at), (b"x\n".to_vec(), Scope::Shared));
    }
    let bound = bound_of(&manager, &files, &[]);
    assert!(bound > state::MAX_GENERATION_BYTES, "{bound}");

    let words = "would need a record of up to";
    let rows = manager.control.revisions(None, 100).unwrap().len();
    let checked = manager
        .check(&command("long", payload.clone()), false, 110)
        .outcome
        .unwrap_err();
    let checked = invalid(checked);
    assert!(checked.contains(words), "{checked}");
    assert_eq!(manager.control.revisions(None, 100).unwrap().len(), rows);
    assert!(!roots_of(&dir).config.path.join(escaped_path(0)).exists());

    let saved = invalid(manager.submit(command("long", payload), 120).unwrap_err());
    assert_eq!(saved, checked, "the same words");
    assert_eq!(manager.generations.current().unwrap(), before);
    let generations = roots_of(&dir).state.path.join(crate::generation::DIRECTORY);
    let listed: Vec<String> = std::fs::read_dir(&generations)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        listed.iter().all(|name| !name.starts_with(".staging.")),
        "{listed:?}"
    );
    let next = before.unwrap() + 1;
    assert!(!generations.join(next.to_string()).exists());
    let row = manager
        .control
        .get(&super::tests::id("long"))
        .unwrap()
        .unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert!(row.problem.unwrap().contains(words));
}

/// FL-P-005. A step down from 2,500 files of long paths to 1,000 other files deletes more than
/// 2,000 files, and the deletions take the record past the bound where its manifest alone fits.
/// A dry run says so before the stage. Break: the deletions left out of the bound, and the dry run
/// passes.
#[test]
fn the_deletions_of_a_step_down_count_in_the_record() {
    let (_dir, manager) = manager();
    let old = |at: usize| PathBuf::from(format!("blocklists/{}{at:05}.txt", "o".repeat(150)));
    let new = |at: usize| {
        PathBuf::from(format!(
            "new/{}/{}{at:05}.txt",
            "n".repeat(220),
            "m".repeat(220)
        ))
    };
    admit_any_count_for_tests(true);
    manager
        .submit(
            command(
                "old",
                Payload::Batch(
                    (0..2_500)
                        .map(|at| Payload::CreateFile {
                            path: old(at),
                            content: "x\n".into(),
                        })
                        .collect(),
                ),
            ),
            100,
        )
        .unwrap();
    admit_any_count_for_tests(false);
    let running = manager
        .files_of(manager.generations.current().unwrap().unwrap())
        .unwrap();
    let mut files: FileSet = running
        .into_iter()
        .filter(|(path, _)| !path.starts_with(crate::LIST_DIR))
        .collect();
    for at in 0..1_000 {
        files.insert(new(at), (b"x\n".to_vec(), Scope::Shared));
    }
    let deletions: Vec<PathBuf> = (0..2_500).map(old).collect();
    assert!(bound_of(&manager, &files, &[]) <= state::MAX_GENERATION_BYTES);
    let bound = bound_of(&manager, &files, &deletions);
    assert!(bound > state::MAX_GENERATION_BYTES, "{bound}");

    let mut step: Vec<Payload> = (0..2_500)
        .map(|at| Payload::DeleteFile { path: old(at) })
        .collect();
    step.extend((0..1_000).map(|at| Payload::CreateFile {
        path: new(at),
        content: "x\n".into(),
    }));
    let step = command("step", Payload::Batch(step));
    let checked = invalid(manager.check(&step, false, 110).outcome.unwrap_err());
    assert!(
        checked.contains("would need a record of up to"),
        "{checked}"
    );
    let refused = invalid(manager.submit(step, 110).unwrap_err());
    assert_eq!(refused, checked);
}

/// A stage below the judgment of a command checks its own record before the rename, and leaves no
/// directory and the same pointer. Break: no check in the stage, and it passes.
#[test]
fn a_stage_refuses_a_record_past_the_bound() {
    let (dir, manager) = manager();
    manager
        .submit(command("first", notes("a", 0, 1)), 100)
        .unwrap();
    let current = manager.generations.current().unwrap();
    let mut files = manager.files_of(current.unwrap()).unwrap();
    for at in 0..200 {
        files.insert(escaped_path(at), (b"x\n".to_vec(), Scope::Shared));
    }
    assert!(bound_of(&manager, &files, &[]) > state::MAX_GENERATION_BYTES);
    let error = manager
        .generations
        .stage(90, current, &files, Vec::new())
        .unwrap_err();
    assert!(
        error.to_string().contains("would need a record of"),
        "{error}"
    );
    let generations = roots_of(&dir).state.path.join(crate::generation::DIRECTORY);
    assert!(!generations.join("90").exists());
    assert!(!generations.join(".staging.90").exists());
    assert_eq!(manager.generations.current().unwrap(), current);
}

/// FL-P-005 and FL-A-004, a test of the TOML alone: the longest record that `MAX_FILES` files at
/// paths of 71 bytes write, with as many deletions, 200 zones of ids of 40 at their longest marks, a thaw and a
/// move each, the longest digests, nonce, revision and parent, and files of 134,217 bytes, which
/// keep the set within its 256 MiB. It fits the ledger. Break: `MAX_FILES` at 4,000.
#[test]
fn the_longest_record_of_short_paths_fits_the_ledger() {
    let path = |kind: &str, at: usize| PathBuf::from(format!("{kind}/{}{at:05}", "p".repeat(64)));
    assert_eq!(path("a", 0).as_os_str().len(), 71);
    let files: FileSet = (0..MAX_FILES)
        .map(|at| (path("a", at), (vec![b'x'; 134_217], Scope::Shared)))
        .collect();
    let mut manifest = manifest_of(&files);
    for entry in &mut manifest {
        entry.digest = [u8::MAX; 32];
    }
    let deletions: Vec<PathBuf> = (0..MAX_FILES).map(|at| path("d", at)).collect();
    let most = JournalMark {
        journal: [u8::MAX; 16],
        sequence: u64::MAX,
        checksum: [u8::MAX; 32],
    };
    let zones: Vec<String> = (0..200)
        .map(|at| format!("{}{at:05}", "z".repeat(35)))
        .collect();
    let marks = Marks {
        zones: zones
            .iter()
            .map(|zone| ZoneMarks {
                zone: zone.clone(),
                base: most,
                head: most,
            })
            .collect(),
        unmarked: Vec::new(),
        thaws: zones
            .iter()
            .map(|zone| ThawRecord {
                zone: zone.clone(),
                sequence: u64::MAX,
                serial_before: u32::MAX,
                serial_after: u32::MAX,
                time: u64::MAX,
                command: [u8::MAX; 16],
                bumped_from: Some([u8::MAX; 32]),
            })
            .collect(),
        moves: zones
            .iter()
            .map(|zone| MoveRecord {
                zone: zone.clone(),
                serial_before: u32::MAX,
                serial_after: u32::MAX,
                replaced: [u8::MAX; 32],
            })
            .collect(),
    };
    let bound = record_bound(u64::MAX, Some(u64::MAX), manifest, &deletions, &marks).unwrap();
    assert!(bound <= state::MAX_GENERATION_BYTES, "{bound}");
}

/// FL-P-002 and FL-A-001. A restore admits an active set of `MAX_FILES` files, refuses one more,
/// and refuses a set under the count whose adoption record passes the bound. It admits a larger
/// set that the record of the archive names. Break: no count, or no record, in `admit_restored`,
/// or no room for a recorded set.
#[test]
fn a_restored_set_holds_the_count_and_the_record() {
    let name = Path::new("generations/7");
    let short: FileSet = (0..MAX_FILES)
        .map(|at| {
            (
                PathBuf::from(format!("notes/{at:05}")),
                (b"x\n".to_vec(), Scope::Shared),
            )
        })
        .collect();
    admit_restored(name, &short, None).expect("at the count");
    let mut over = short.clone();
    over.insert(
        PathBuf::from("notes/one-more"),
        (b"x\n".to_vec(), Scope::Shared),
    );
    assert_eq!(
        admit_restored(name, &over, None).unwrap_err().to_string(),
        "generations/7, setting configuration: holds 2001 files, and a restored configuration \
         holds 2000 at most where the ledger of the archive does not record them"
    );
    // Decision 696: a set that the record of the archive names, as an older build left it, at the
    // count of a set already recorded. A record that leaves out one file of the set holds no room.
    let record = |files: &FileSet| ConfigGeneration {
        revision: 7,
        parent_revision: None,
        manifest: manifest_of(files),
        deletions: Vec::new(),
        journals: Vec::new(),
        unmarked: Vec::new(),
        thaws: Vec::new(),
        moves: Vec::new(),
        nonce: None,
    };
    let mut older = over.clone();
    for at in 0..500 {
        older.insert(
            PathBuf::from(format!("notes/older{at:05}")),
            (b"x\n".to_vec(), Scope::Shared),
        );
    }
    admit_restored(name, &older, Some(&record(&older))).expect("the record holds it");
    let mut partial = older.clone();
    partial.remove(Path::new("notes/one-more"));
    let error = admit_restored(name, &older, Some(&record(&partial))).unwrap_err();
    assert!(error.to_string().contains("holds 2501 files"), "{error}");
    let long: FileSet = (0..200)
        .map(|at| (escaped_path(at), (b"x\n".to_vec(), Scope::Shared)))
        .collect();
    let error = admit_restored(name, &long, None).unwrap_err().to_string();
    assert!(error.starts_with("generations/7, setting generation: would need a record of up to"));
}

/// The marks that a restore counts for each zone are those of its longest journal mark and one
/// move, so a set of zones meets a bound that names them. Break: no marks in the bound of a
/// restore, and the set of 200 zones and 1,600 notes passes.
#[test]
fn a_restore_counts_the_marks_of_each_zone() {
    let name = Path::new("generations/7");
    let zone = |at: usize| format!("{}{at:05}", "z".repeat(35));
    let mut files: FileSet = FileSet::new();
    for at in 0..200 {
        for file in ["zone.toml", "records.zone"] {
            files.insert(
                PathBuf::from(format!("zones/{}/{file}", zone(at))),
                (b"x\n".to_vec(), Scope::Shared),
            );
        }
    }
    let path = |at: usize| {
        PathBuf::from(format!(
            "notes/{}/{}{at:05}",
            "p".repeat(250),
            "q".repeat(15)
        ))
    };
    for at in 0..1_600 {
        files.insert(path(at), (b"x\n".to_vec(), Scope::Shared));
    }
    let alone = record_bound(
        u64::MAX,
        Some(u64::MAX),
        manifest_of(&files),
        &[],
        &Marks::default(),
    )
    .unwrap();
    assert!(alone <= state::MAX_GENERATION_BYTES, "{alone}");
    let error = admit_restored(name, &files, None).unwrap_err().to_string();
    assert!(error.contains("would need a record of up to"), "{error}");
}

/// FL-X-001 and FL-A-002. The adoption of a restore carries each move of the record of the archive
/// that no projection landed, so the bound counts them: a record of four moves for each of 200
/// zones takes the bound past the ledger's, where one move for each zone fits. Break: the moves of
/// the record left out of the bound, and the set passes.
#[test]
fn a_restore_counts_the_moves_that_its_record_carries() {
    let name = Path::new("generations/7");
    let zone = |at: usize| format!("{}{at:05}", "z".repeat(35));
    let mut files = FileSet::new();
    for at in 0..200 {
        for file in ["zone.toml", "records.zone"] {
            files.insert(
                PathBuf::from(format!("zones/{}/{file}", zone(at))),
                (b"x\n".to_vec(), Scope::Shared),
            );
        }
    }
    let path = |at: usize| PathBuf::from(format!("notes/{}{at:05}", "p".repeat(245)));
    for at in 0..1_250 {
        files.insert(path(at), (b"x\n".to_vec(), Scope::Shared));
    }
    let moves: Vec<MoveRecord> = (0..200)
        .flat_map(|at| {
            (0..4).map(move |n| MoveRecord {
                zone: zone(at),
                serial_before: n,
                serial_after: n + 1,
                replaced: [u8::MAX; 32],
            })
        })
        .collect();
    let mut record = ConfigGeneration {
        revision: 7,
        parent_revision: Some(6),
        manifest: manifest_of(&files),
        deletions: Vec::new(),
        journals: Vec::new(),
        unmarked: Vec::new(),
        thaws: Vec::new(),
        moves: Vec::new(),
        nonce: Some([7; 16]),
    };
    admit_restored(name, &files, Some(&record)).expect("one move for each zone fits");
    record.moves = moves;
    assert!(record.to_bytes().unwrap().len() <= state::MAX_GENERATION_BYTES);
    let error = admit_restored(name, &files, Some(&record))
        .unwrap_err()
        .to_string();
    assert!(error.contains("would need a record of up to"), "{error}");
}
