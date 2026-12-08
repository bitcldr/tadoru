//! The serial witness of `tadoru restore`: the copy of the archive, the dry run, the preflight
//! before the mark, the check of the frozen journals, and the merge after the files.
//!
//! A restore has no log, so each step prints its lines. The words come from `config`, which its
//! tests hold.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use config::{ConfigManager, Roots};

use super::restore_zones::restored_zones;

/// The copy of the serial witness of the archive, from its manifest entry alone, opened once and
/// before anything else opens it: the database of the part alone is copied into a state file of
/// its own in a folder under the staging directory, with the checks of a start. `None` where the
/// archive carries none.
pub(super) fn copy_of(
    staged: &state::backup::Staged,
) -> Result<Option<state::SerialWitness>, String> {
    let Some(file) = staged
        .witness_copy()
        .map_err(|error| format!("{error}. Nothing was replaced"))?
    else {
        return Ok(None);
    };
    let directory = scratch(staged, "witness-copy")?;
    state::SerialWitness::open_copy(&file, &directory)
        .map(Some)
        .map_err(|error| {
            format!(
                "the copy of the serial witness in this archive does not read: {error}. Nothing \
                 was replaced. Restore another archive"
            )
        })
}

/// The start of the dry run of the witness: its scratch directory under the staging directory,
/// and the copies of the ledgers there, or the refusal of their copy, which the dry run names in
/// its place.
pub(super) struct DryStart {
    scratch: PathBuf,
    copies: Result<config::DryCopies, config::WitnessRestoreRefused>,
}

/// The scratch copies of `control.sqlite` here and of the ledger that the restore puts in place,
/// first in the dry run, so it reads the mark `witness_since` of each from its copy and opens no
/// ledger of the node.
pub(super) fn dry_copies(
    roots: &Roots,
    staged: &state::backup::Staged,
) -> Result<DryStart, String> {
    let scratch = scratch(staged, "witness-dry-run")?;
    #[cfg(all(test, debug_assertions))]
    if let Some(taken) = NO_ROOM.with(std::cell::Cell::take) {
        // A file where a copy goes, as a full disk refuses that copy.
        let taken = scratch.join(taken);
        std::fs::create_dir_all(taken.parent().unwrap_or(&scratch))
            .and_then(|()| std::fs::write(&taken, ""))
            .map_err(|error| format!("the hook of the tests failed: {error}"))?;
    }
    let copies = config::WitnessRestore::dry_copies(
        &roots.state.path,
        &ledger_put_back(roots, staged),
        &scratch,
    );
    Ok(DryStart { scratch, copies })
}

/// Whether the mark `witness_since` stands in the ledger here, and whether it stands in the ledger
/// that the restore puts in place: from the copies of the dry run where `dry` holds them, and else
/// from the ledgers, which the run opens. A ledger that does not read gives no mark: the check that
/// reads it refuses later, with its own words.
pub(super) fn marks(
    roots: &Roots,
    staged: &state::backup::Staged,
    dry: Option<&DryStart>,
) -> (bool, bool) {
    if let Some(dry) = dry {
        return match &dry.copies {
            Ok(copies) => copies.marks().unwrap_or((false, false)),
            Err(_) => (false, false),
        };
    }
    // The ledger here is read before the checks that refuse its names, so its names, the file and
    // each side file, are looked at first with no link followed and no file opened: a name that
    // stands as no regular file, or with a second name, gives no mark, and the check of the names
    // after this refuses it with its own words. The read writes no page of the file and of its
    // `-wal`, but it can make an empty `-wal` and it writes the `-shm`, the index of the log, in
    // the state root. It opens the main name with `O_NOFOLLOW` and `O_NONBLOCK` and reads its type
    // with `fstat` before SQLite opens it, and it refuses a side file that is no regular file or
    // that has a second name, so SQLite meets no FIFO and no link at any name of the ledger, and
    // writes no file outside the root. A ledger that it refuses gives no mark, and the preflight
    // reads it again after those checks. The staged ledger is a copy of the restore.
    let marked = |ledger: Result<state::ControlStore, state::StoreError>| {
        ledger
            .and_then(|ledger| ledger.witness_since())
            .is_ok_and(|since| since.is_some())
    };
    let here = match ledger_names_plain(&roots.state.path) {
        true => marked(state::ControlStore::open_read_only(&roots.state.path)),
        false => false,
    };
    let put_back = ledger_put_back(roots, staged);
    match put_back == roots.state.path {
        true => (here, here),
        false => (here, marked(state::ControlStore::open(&put_back))),
    }
}

/// Whether each name of the ledger under `state_root` that stands, the file and its side files, is
/// a regular file with no second name, looked at with no link followed and no file opened. A read
/// alone writes the `-shm`, so a second name of it would take that write outside the state root.
fn ledger_names_plain(state_root: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    std::iter::once("").chain(state::backup::SIDE_FILES).all(
        |side| match std::fs::symlink_metadata(
            state_root.join(format!("{}{side}", state::control::FILE)),
        ) {
            Ok(metadata) => metadata.file_type().is_file() && metadata.nlink() == 1,
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        },
    )
}

/// The directory of the ledger that the restore puts in place: the staged one of an archive that
/// carries one, and the one of this node otherwise, which stays.
fn ledger_put_back(roots: &Roots, staged: &state::backup::Staged) -> PathBuf {
    match super::restore::carries_ledger(&staged.manifest) {
        true => staged.directory.path().join("state"),
        false => roots.state.path.clone(),
    }
}

/// A scratch directory of the witness under the staging directory, which the restore removes.
/// It lies beside the staged state root, so no entry of the manifest names it. It is made new, and
/// one that is there already refuses: the stage refuses any name beside `state`, and a directory
/// that came from the archive could hold a side file of a scratch store.
fn scratch(staged: &state::backup::Staged, name: &str) -> Result<PathBuf, String> {
    let path = staged.directory.path().join(name);
    std::fs::create_dir(&path).map_err(|error| {
        format!(
            "could not make {} for the serial witness of the restore: {error}. Nothing was \
             replaced",
            path.display()
        )
    })?;
    Ok(path)
}

/// The revision that the restore puts back, read from its staged generation, for the judgment of
/// each zone against the rows after the restore.
///
/// A catalog zone takes the serial of its row in the witness after the restore, as the start
/// after it does.
fn put_back(
    roots: &Roots,
    staged: &state::backup::Staged,
    preflight: &config::WitnessPreflight,
) -> Result<config::Unserved, String> {
    let refused = |error: String| {
        format!(
            "this archive holds a configuration this server cannot use, so nothing was replaced: \
             {error}"
        )
    };
    let generations = config::Generations::new(&staged.directory.path().join("state"));
    let revision = generations
        .current()
        .map_err(|error| refused(error.to_string()))?
        .ok_or_else(|| refused(String::from("it names no active configuration")))?;
    let rows = |apex: &dns_proto::Name<'_>| preflight.witnessed(apex);
    config::snapshot_in(&generations.directory(revision), roots, revision, &rows)
        .map_err(|error| refused(error.to_string()))
}

/// The roots of a manager over the scratch copy of the ledger of the dry run, which reads the
/// records of the cuts and the remakes there and writes nothing of this node.
fn scratch_roots(here: &Path) -> Roots {
    let decided = |name: &str| config::Decided {
        path: here.join(name),
        source: config::Source::Flag,
    };
    Roots {
        config: decided("config"),
        state: config::Decided {
            path: here.to_path_buf(),
            source: config::Source::Flag,
        },
        runtime: decided("run"),
    }
}

/// What the dry run says, the zones whose frozen journals refuse the run with `--yes`, and what
/// came of the scratch copy of the ledger of this node.
pub(super) struct Preview {
    pub lines: Vec<String>,
    pub refused: BTreeSet<zone::ZoneId>,
    pub ledger: DryLedger,
    /// The scratch copy of the ledger of this node, where the dry run of the witness made it: past
    /// its preflight, and past a refusal of the preflight or of a thaw that no journal here holds,
    /// since the run with `--yes` judges the stub zones before both.
    pub settled: Option<PathBuf>,
}

impl Preview {
    /// Write to `report` the line of a dry run that judged no stub zone, since it holds no copy of
    /// the ledger: it could not write its copies, or the dry run of the witness refused before it
    /// made them. Then a line for each stub zone of the running revision, or zone that can be one,
    /// with a journal file of its id here, which the restored revision of `staged` holds
    /// ([`config::StubAtRestore::unjudged`]): the run with `--yes` refuses for it where the
    /// restore changes it, and a stub that the restore drops refuses nothing. No line where
    /// `retry`, since a run of the same archive takes every stub as a warning, and none where the
    /// running revision can hold no stub zone. Gives back `false`, the answer to whether a stub
    /// refuses the run, since it judges none. The revision is read from its directory alone, as no
    /// database of the node opens here: a zone that the record of the revision holds and its
    /// directory lost, which the run with `--yes` still judges, gets no line, and neither does a
    /// stub whose trace of a journal only the ledger holds.
    pub(super) fn stubs_unjudged(
        &self,
        roots: &Roots,
        staged: &state::backup::Staged,
        retry: bool,
        report: &mut dyn std::io::Write,
    ) -> Result<bool, String> {
        if retry {
            return Ok(false);
        }
        let Some(unjudged) = config::StubAtRestore::unjudged(&roots.state.path) else {
            return Ok(false);
        };
        let line = match self.ledger {
            DryLedger::Unwritten => String::from(
                "the dry run could not write its scratch copies, so it judged no stub zone of the \
                 running revision. Free space on the disk of TMPDIR, or run the dry run with TMPDIR \
                 on a larger disk, to see whether --yes refuses the restore for one",
            ),
            DryLedger::Settled(_) | DryLedger::Refused => String::from(
                "the dry run of the serial witness was refused before it made its copy of the \
                 ledger, so it did not judge the stub zones of the running revision. With --yes, a \
                 stub zone that this restore changes refuses it before the serial witness",
            ),
        };
        let mut lines = vec![line];
        match unjudged {
            Ok(stubs) => {
                let restored = restored_zones(&staged.manifest);
                lines.extend(
                    stubs
                        .iter()
                        .filter(|stub| restored.contains(&stub.zone))
                        .map(unjudged_stub),
                );
            }
            Err(why) => lines.push(format!(
                "the dry run could not read the zones of the running revision ({why}), so it names \
                 no stub zone"
            )),
        }
        for line in lines {
            writeln!(report, "{line}").map_err(|error| format!("the preview failed: {error}"))?;
        }
        Ok(false)
    }
}

/// The line of a dry run for a stub zone of the running revision, or a zone that can be one, with a
/// journal file of its id here, which the dry run did not judge. A reason of several lines, such as
/// the error of a TOML parse, is put on one line, so the report keeps one line for each zone.
fn unjudged_stub(stub: &config::UnjudgedStub) -> String {
    let one_line = |why: &str| {
        why.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let zone = &stub.zone;
    let what = match &stub.unread {
        None => format!("zone {zone} is a stub zone of the running revision"),
        Some(why) => format!(
            "zone {zone} can be a stub zone of the running revision, since its zone.toml does not \
             read ({})",
            one_line(why)
        ),
    };
    let journal = match &stub.journal {
        None => String::from("a journal file of that id is here"),
        Some(why) => format!(
            "the place of its journal file cannot be looked at ({})",
            one_line(why)
        ),
    };
    format!(
        "{what}, and {journal}. With --yes, this restore is refused for it where it changes the \
         stub or makes it a primary zone"
    )
}

/// The scratch copy of the ledger of this node, for the judgment of the frozen journals.
pub(super) enum DryLedger {
    /// The directory of the copy that the dry run of the witness settled.
    Settled(PathBuf),
    /// The dry run of the witness refused. The copy can be missing or empty then, and the run with
    /// `--yes` stops at that refusal before it judges a frozen journal.
    Refused,
    /// The dry run could not write its scratch copies of the stores, such as on a full staging
    /// disk. The run with `--yes` makes none, so this stops it at nothing.
    Unwritten,
}

/// The dry run of the witness: the preflight on the scratch copies of `control.sqlite` and of the
/// ledger that the restore puts in place from `dry`, and on `here`, the witness that the plan of
/// the times read from its copy of the state file. It changes no file of this node, and says what
/// it would settle, the preview of the merge, what the revision of the restore does with
/// each zone, and each refusal of the run with `--yes`. The caller holds the claim of the state
/// root, so no writer of SQLite runs while the copies are made.
pub(super) fn preview(
    roots: &Roots,
    staged: &state::backup::Staged,
    copy: Option<&state::SerialWitness>,
    now: i64,
    dry: DryStart,
    here: Option<state::WitnessHere>,
) -> Result<Preview, String> {
    let rerun = state::backup::unfinished(&roots.state.path);
    let DryStart { scratch, copies } = dry;
    let mut preview = Preview {
        lines: Vec::new(),
        refused: BTreeSet::new(),
        ledger: DryLedger::Refused,
        settled: None,
    };
    // The plan of the times read no witness where it refused, and the dry run named that refusal:
    // the run with `--yes` stops there, before the witness.
    let Some(here) = here else {
        return Ok(preview);
    };
    let preflight = match copies.and_then(|copies| {
        config::WitnessRestore::dry_run(copies, here, copy, rerun, now, &scratch)
    }) {
        Ok(preflight) => {
            preview.ledger = DryLedger::Settled(scratch.join("here"));
            preview.settled = Some(scratch.join("here"));
            preflight
        }
        // No refusal of the run with `--yes`, so no line says "with --yes".
        Err(
            unwritten @ config::WitnessRestoreRefused {
                error: config::WitnessRestoreError::Scratch(_),
                ..
            },
        ) => {
            preview.lines = unwritten.lines();
            preview.ledger = DryLedger::Unwritten;
            return Ok(preview);
        }
        Err(refused) => {
            if refused.copied {
                preview.settled = Some(scratch.join("here"));
            }
            let mut lines = refused.lines();
            let refusal = lines.pop().unwrap_or_default();
            preview.lines = lines;
            preview.lines.push(format!("with --yes, {refusal}"));
            return Ok(preview);
        }
    };
    preview.lines.extend(preflight.lines());
    // The thaws of the restored revision, from the scratch copies of the ledger that the restore
    // puts in place and of the ledger here, as the run checks them before its mark. A refusal stops
    // the run there, so nothing after it is judged.
    let put_back_copy = match ledger_put_back(roots, staged) == roots.state.path {
        true => scratch.join("here"),
        false => scratch.join("staged"),
    };
    let unheld = unheld_thaws(
        roots,
        &put_back_copy,
        &scratch.join("here"),
        staged.manifest.revision.value(),
        rerun,
    );
    if !unheld.is_empty() {
        for (zone, refusal) in unheld {
            preview.refused.extend(zone);
            preview
                .lines
                .push(format!("with --yes, this restore is refused: {refusal}"));
        }
        // Every refusal stops the judgment of the frozen journals, one with no zone too.
        preview.ledger = DryLedger::Refused;
        return Ok(preview);
    }
    // Each secondary zone of the restored revision transfers again, whatever the witness holds.
    let restored = put_back(roots, staged, &preflight);
    if let Ok(restored) = &restored {
        preview.lines.extend(
            config::RestoreJudgment::transfers_again(restored)
                .iter()
                .map(config::RestoreJudgment::line),
        );
    }
    if !preflight.witnessed {
        return Ok(preview);
    }
    let restored = restored?;
    preview.lines.extend(
        config::restore_judgments(&restored, &preflight, now)
            .iter()
            .map(config::RestoreJudgment::line),
    );
    // The records of the cuts and the remakes, from the copy of the ledger that the dry run
    // settled, so the check reads what the run reads and opens no database of this node.
    let manager = ConfigManager::open_beside(&scratch_roots(&scratch.join("here"))).ok();
    // The running kind of each zone from the files of this node and the same copy of the ledger,
    // for the way out of each refusal.
    let here = ConfigManager::open_beside_ledger_at(roots, &scratch.join("here")).ok();
    for refusal in
        config::frozen_past_restore(&roots.state.path, &restored, &preflight, manager.as_ref())
    {
        preview.refused.insert(refusal.zone().clone());
        preview.lines.push(format!(
            "with --yes, this restore is refused: {}",
            refusal.line_for(here.as_ref())
        ));
    }
    Ok(preview)
}

/// The preflight, under the claim and the lock of the prune and before the mark: it settles the
/// audit rows of this node, previews the merge, and writes the mark that the witness exists into
/// the ledger that the restore puts in place where the witness here is lost. That ledger is closed
/// and its log folded into its file here, because the restore puts the file in place alone. Then
/// the check of the frozen journals against the rows after the restore. It prints its lines, and a
/// refusal prints each settle that stands first. Nothing of the installation is replaced on a
/// refusal.
pub(super) fn preflight(
    roots: &Roots,
    staged: &state::backup::Staged,
    copy: Option<&state::SerialWitness>,
    now: i64,
) -> Result<config::WitnessPreflight, String> {
    let state_root = &roots.state.path;
    let rerun = state::backup::unfinished(state_root);
    let here = state::ControlStore::open(state_root).map_err(|error| {
        format!("the ledger of this state root cannot be opened: {error}. Nothing was replaced")
    })?;
    let put_back_ledger = match super::restore::carries_ledger(&staged.manifest) {
        true => Some(
            state::ControlStore::open(&staged.directory.path().join("state"))
                .map_err(|error| format!("this archive's command log cannot be opened: {error}"))?,
        ),
        false => None,
    };
    let restore = config::WitnessRestore {
        state_root,
        ledger: &here,
        copy,
        now,
    };
    let preflight = restore
        .preflight(
            put_back_ledger.as_ref().unwrap_or(&here),
            rerun,
            &scratch(staged, "witness-preflight")?,
        )
        .map_err(|refused| {
            let mut lines = refused.lines();
            let refusal = lines.pop().unwrap_or_default();
            super::print_lines(&lines);
            refusal
        })?;
    // Before the mark: a thaw of the restored revision that no journal here holds refuses the
    // revision of the restore once its files are in place, and no run of the restore then finishes.
    // Read while the ledger of the archive is open, which its close then folds.
    let unheld = unheld_thaws(
        roots,
        &ledger_put_back(roots, staged),
        state_root,
        staged.manifest.revision.value(),
        rerun,
    );
    if let Some(ledger) = put_back_ledger {
        ledger.close().map_err(|error| {
            format!(
                "the command log of this archive could not be written whole in the staging \
                 directory, a folder under TMPDIR that the restore removes ({error}). Nothing was \
                 replaced. Run the restore again"
            )
        })?;
    }
    drop(here);
    super::print_lines(&preflight.lines());
    if !unheld.is_empty() {
        let refused: Vec<String> = unheld.into_iter().map(|(_, refusal)| refusal).collect();
        return Err(refused.join("\n"));
    }
    // Each secondary zone of the restored revision transfers again, whatever the witness holds.
    let restored = put_back(roots, staged, &preflight);
    if let Ok(restored) = &restored {
        super::print_lines(
            &config::RestoreJudgment::transfers_again(restored)
                .iter()
                .map(config::RestoreJudgment::line)
                .collect::<Vec<_>>(),
        );
    }
    if preflight.witnessed {
        let restored = restored?;
        let manager = match no_manager() {
            true => None,
            false => ConfigManager::open_beside(roots).ok(),
        };
        let refused: Vec<String> =
            config::frozen_past_restore(state_root, &restored, &preflight, manager.as_ref())
                .iter()
                .map(|refusal| refusal.line_for(manager.as_ref()))
                .collect();
        if !refused.is_empty() {
            return Err(refused.join("\n"));
        }
    }
    Ok(preflight)
}

/// Each thaw of revision `revision`, the revision that the restore puts back, that no journal here
/// holds, as the refusal of the restore with its way out, by its zone. `put_back` is the
/// directory of the ledger that the restore puts in place, and `here` that of the ledger of this
/// node, or their scratch copies in the dry run. The journals are those of the state root.
///
/// After the files, the restored revision runs, and a thaw of its record that its journal does not
/// hold refuses the revision of the restore ([`config::StoppedHandle::unheld_thaws_of`]). A zone with no
/// journal here, as on a new machine, passes. Where a start here appends this very thaw,
/// the way out is a start first. Else the journal here cannot take it, and the way out is an
/// archive of another revision, or a machine with no journal of the zone. While the mark of an
/// earlier run stands, `rerun`, no start runs: the words say what not to do.
pub(super) fn unheld_thaws(
    roots: &Roots,
    put_back: &Path,
    here: &Path,
    revision: u64,
    rerun: bool,
) -> Vec<(Option<zone::ZoneId>, String)> {
    #[cfg(all(test, debug_assertions))]
    if BEFORE_THE_CHECK.with(|before| before.replace(false)) {
        return Vec::new();
    }
    let unread = |error: config::CommandError| {
        vec![(
            None,
            format!(
                "the restore could not read the record of revision {revision} in the command log \
                 that it puts in place, to check the thaws of that revision: {error}. Nothing was \
                 replaced"
            ),
        )]
    };
    #[cfg(all(test, debug_assertions))]
    if UNREAD_RECORD.with(|unread| unread.replace(false)) {
        return unread(config::CommandError::Invalid(config::ConfigError::invalid(
            put_back,
            "generation",
            String::from("a record that does not read, for a test"),
        )));
    }
    let unheld = match ConfigManager::open_beside_ledger_at(roots, here).and_then(|here| {
        ConfigManager::open_beside_ledger_at(roots, put_back)
            .and_then(|manager| manager.stopped().unheld_thaws_of(revision, &here))
    }) {
        Ok(unheld) => unheld,
        Err(error) => return unread(error),
    };
    unheld
        .into_iter()
        .map(|(zone, appends)| {
            let start_first = appends.is_some();
            let refusal = thaw_refusal(&zone, revision, start_first, rerun, &roots.state.path);
            (Some(zone), refusal)
        })
        .collect()
}

/// The refusal of a restore whose revision `revision` thaws `zone` and no journal here holds the
/// thaw, with its way out: a start first where `start_first`, an archive of a later revision else,
/// and while the mark of an earlier run stands, `rerun`, what not to do. The same words serve the
/// revision of the restore that a waiting thaw refuses after the files, which a build before this
/// check could reach.
pub(super) fn thaw_refusal(
    zone: &zone::ZoneId,
    revision: u64,
    start_first: bool,
    rerun: bool,
    state_root: &Path,
) -> String {
    match (rerun, start_first) {
        (true, _) => format!(
            "zone {zone}: revision {revision}, which this restore puts back, thaws the zone, and the \
             journal here does not hold that thaw, so the restore cannot record its revision, and no start \
             runs while the restore is unfinished. Keep the server stopped, and do not delete {} \
             by hand: a start would then take the configuration files from before the restore as \
             edits. This build has no way to finish such a restore",
            state::backup::unfinished_path(state_root).display()
        ),
        (false, true) => format!(
            "zone {zone}: revision {revision} of this archive thaws the zone, and its journal here \
             does not hold that thaw yet, so the restore could not record its revision. Start the \
             server first, so that it appends the thaw, then restore. Nothing was replaced"
        ),
        (false, false) => format!(
            "zone {zone}: revision {revision} of this archive thaws the zone, and the journal of \
             the zone here does not hold that thaw, and a start here cannot append it, so the \
             restore could not record its revision. Restore an archive of a revision made after \
             that thaw, or of one from before it. A machine that holds no journal of the zone, \
             such as a new one, takes this archive. Nothing was replaced"
        ),
    }
}

#[cfg(all(test, debug_assertions))]
thread_local! {
    /// Set by a test so that the next check of the frozen journals with `--yes` finds no manager,
    /// as where the ledger beside the restore does not open.
    pub(super) static NO_MANAGER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Set by a test to a path under the scratch directory of the next dry run, where a file then
    /// stands so that a copy cannot be written there, as on a full staging disk.
    pub(super) static NO_ROOM: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
    /// Set by a test so that the next check of the thaws of the restored revision finds none, as a
    /// build before that check ran.
    pub(super) static BEFORE_THE_CHECK: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// Set by a test so that the next check of the thaws of the restored revision reads a record
    /// that does not read.
    pub(super) static UNREAD_RECORD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether a test took the manager away from the next check of the frozen journals, which
/// then reads no record of a cut or a remake. Outside tests it never does.
#[cfg(all(test, debug_assertions))]
fn no_manager() -> bool {
    NO_MANAGER.with(|no| no.replace(false))
}

/// The twin of [`no_manager`] in a build without the hook.
#[cfg(not(all(test, debug_assertions)))]
fn no_manager() -> bool {
    false
}

/// The merge, after the files of the restore are in place: it settles the restored ledger, opens
/// the witness as a start does, merges the copy, and writes the mark where a store stands. It gives
/// what it did and its lines, for the report of the restore. The mark of the restore stands on a
/// refusal, so a run of the same archive takes it up again.
///
/// `here` is what the preflight found of the witness of this node, before the files. Where it found
/// none of its own, the ledger in place is the archive's, whose mark reads as a lost witness to the
/// open: the lines say what the preflight said, that the node had no witness of its own.
pub(super) fn merge(
    roots: &Roots,
    copy: Option<&state::SerialWitness>,
    here: config::WitnessHereKind,
    now: i64,
) -> Result<(config::WitnessRestored, Vec<String>), String> {
    let state_root = &roots.state.path;
    let ledger = state::ControlStore::open(state_root).map_err(|error| {
        format!(
            "the files are restored and the ledger could not be opened: {error}. Run the same \
             archive again"
        )
    })?;
    let restore = config::WitnessRestore {
        state_root,
        ledger: &ledger,
        copy,
        now,
    };
    let mut restored = restore.merge().map_err(|refused| {
        let mut lines = refused.lines();
        let refusal = lines.pop().unwrap_or_default();
        super::print_lines(&lines);
        format!("the files are restored, and {refusal}")
    })?;
    if here == config::WitnessHereKind::Absent
        && let Some(state::WitnessFound::Lost { moved }) = &restored.found
    {
        restored.found = Some(state::WitnessFound::Unowned {
            moved: moved.clone(),
        });
    }
    let lines = restored.lines();
    Ok((restored, lines))
}

/// The directory of the revision that `staged` puts back, as the restore stages it.
pub(super) fn restored_directory(staged: &state::backup::Staged) -> PathBuf {
    config::Generations::new(&staged.directory.path().join("state"))
        .directory(staged.manifest.revision.value())
}
