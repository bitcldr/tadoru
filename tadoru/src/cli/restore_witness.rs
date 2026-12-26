//! The serial witness of `tadoru restore`: the copy of the archive, the dry run, the preflight
//! before the mark, the check of the frozen journals, and the merge after the files.
//!
//! A restore has no log, so each step prints its lines. The words come from `config`, which its
//! tests hold.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use config::{ConfigManager, Roots};

use super::restore_keys::Keys;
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
    /// The node mark that the restore goes by, by [`mark_by`]: none where the copies refused.
    mark: Option<state::NodeMark>,
    /// Whether the archive carries a ledger.
    carries: bool,
}

impl DryStart {
    /// The state file of the copy of the ledger that the restore puts in place, which the dry run
    /// settles and its build takes: the copy of the ledger of the archive where it carries one,
    /// and else the copy of the ledger here.
    pub(super) fn ledger_file(&self) -> PathBuf {
        let copy = match self.carries {
            true => "staged",
            false => "here",
        };
        self.scratch.join(copy).join(state::STATE_FILE)
    }

    /// Whether the node mark did not read, so a kept witness counts as lost, as in the run.
    pub(super) fn unknown(&self) -> bool {
        self.mark == Some(state::NodeMark::Unknown)
    }
}

/// The node mark that a restore goes by, in a preview and in a run alike: in a run again of an
/// archive, the mark of the line of its earlier run where that line holds one, and else `copied`,
/// the mark that the copy of the ledger of the node read.
fn mark_by(
    roots: &Roots,
    line: Option<state::NodeMark>,
    copied: state::NodeMark,
) -> state::NodeMark {
    match line {
        Some(mark) if state::backup::unfinished(&roots.state.path) => mark,
        _ => copied,
    }
}

/// The scratch copies of the ledger here and of the ledger that the restore puts in place,
/// first in a preview and in a run, so each reads the mark `witness_since` of each from its copy
/// and opens no ledger of the node.
pub(super) fn dry_copies(
    roots: &Roots,
    staged: &state::backup::Staged,
    line: Option<state::NodeMark>,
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
    let mark = copies
        .as_ref()
        .ok()
        .map(|copies| mark_by(roots, line, copies.node().mark));
    Ok(DryStart {
        scratch,
        copies,
        mark,
        carries: super::restore::carries_ledger(&staged.manifest),
    })
}

/// Whether the mark `witness_since` stands in the ledger here, and whether it stands in the ledger
/// that the restore puts in place, from the copies of `dry`: a preview and a run read them so, and
/// open no ledger of the node. A ledger that does not copy gives no mark: the check that reads it
/// refuses later, with its own words.
pub(super) fn marks(dry: &DryStart) -> (bool, bool) {
    match (&dry.copies, dry.mark) {
        (Ok(copies), Some(mark)) => copies.marks(mark).unwrap_or((false, false)),
        _ => (false, false),
    }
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
fn put_back_revision(
    roots: &Roots,
    staged: &state::backup::Staged,
    preflight: &config::WitnessPreflight,
) -> Result<settings::Unserved, String> {
    put_back_with(roots, staged, &|apex| preflight.witnessed(apex))
}

/// [`put_back_revision`] with the rows of the witness that `rows` gives.
pub(super) fn put_back_with(
    roots: &Roots,
    staged: &state::backup::Staged,
    rows: settings::zones::Rows<'_>,
) -> Result<settings::Unserved, String> {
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
    config::snapshot_in(&generations.directory(revision), roots, revision, rows)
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
    /// restore changes it, and a stub that the restore drops refuses nothing. No line in a run
    /// again, since a run of the same archive takes every stub as a warning, and none where the
    /// running revision can hold no stub zone. Gives back `false`, the answer to whether a stub
    /// refuses the run, since it judges none. The revision is read from its directory alone, as no
    /// database of the node opens here: a zone that the record of the revision holds and its
    /// directory lost, which the run with `--yes` still judges, gets no line, and neither does a
    /// stub whose trace of a journal only the ledger holds.
    pub(super) fn stubs_unjudged(
        &self,
        roots: &Roots,
        staged: &state::backup::Staged,
        run: super::restore::Run,
        report: &mut dyn std::io::Write,
    ) -> Result<bool, String> {
        if run == super::restore::Run::Again {
            return Ok(false);
        }
        let Some(unjudged) = config::StubAtRestore::unjudged(&roots.state.path) else {
            return Ok(false);
        };
        let line = match self.ledger {
            DryLedger::Unwritten => String::from(
                "the dry run could not write its scratch copies, so it judged no stub zone of the \
                 running revision. Free space on the disk of the state root to see whether --yes \
                 refuses the restore for one",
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

/// The dry run of the witness: the preflight on the scratch copies of the ledger here and of the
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
    (dry, run): (DryStart, super::restore::Run),
    (here, keys): (Option<state::WitnessHere>, &Keys),
) -> Result<Preview, String> {
    let unknown = dry.unknown();
    let DryStart {
        scratch, copies, ..
    } = dry;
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
    // The ledger here that a restore of an archive with no ledger keeps refuses the run before
    // its witness, as in the run.
    if let Ok(copies) = &copies
        && !super::restore::carries_ledger(&staged.manifest)
        && let Err(refusal) = kept_ledger_checked(copies.node())
    {
        preview
            .lines
            .push(super::restore_lines::refused_with_yes(&refusal.replacen(
                ". Nothing was replaced",
                "",
                1,
            )));
        return Ok(preview);
    }
    let word = |apex: &[u8], own: Option<&[u8; 32]>| keys.word(apex, own);
    let preflight = match copies.and_then(|copies| {
        config::WitnessRestore::dry_run(
            copies,
            (here, unknown),
            copy,
            keys.signing(&staged.manifest, &word),
            UnixSeconds::new(now),
            &scratch,
        )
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
            let refusal = match run.marked() {
                true => {
                    super::restore_takeover::witness_under_a_mark(&refused.error).unwrap_or(refusal)
                }
                false => refusal,
            };
            preview.lines = lines;
            preview
                .lines
                .push(super::restore_lines::refusal_with_yes(&refusal));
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
        (run, keys),
    );
    if !unheld.is_empty() {
        for (zone, refusal) in unheld {
            preview.refused.extend(zone);
            preview
                .lines
                .push(super::restore_lines::refused_with_yes(&refusal));
        }
        // Every refusal stops the judgment of the frozen journals, one with no zone too.
        preview.ledger = DryLedger::Refused;
        return Ok(preview);
    }
    // Each secondary zone of the restored revision transfers again, whatever the witness holds.
    let restored = put_back_revision(roots, staged, &preflight);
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
    preview
        .lines
        .extend(keys.hold_lines(&preflight, &restored, &roots.state.path));
    preview.lines.extend(
        config::restore_judgments(&restored, &preflight, UnixSeconds::new(now))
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
        let line = match run.marked() {
            true => super::restore_takeover::frozen_under_a_mark(&refusal, here.as_ref()),
            false => refusal.line_for(here.as_ref()),
        };
        preview
            .lines
            .push(super::restore_lines::refused_with_yes(&line));
    }
    Ok(preview)
}

/// What the preflight of a run left before the mark: what stood of the witness of this node, the
/// node mark that decided it, the merge into the build, and the build at `state.sqlite.restore`.
pub(super) struct Preflown {
    /// Where N, the copy of the ledger of this node, lies until the restore returns.
    pub node_at: PathBuf,
    pub mark: state::NodeMark,
    pub restored: config::WitnessRestored,
    pub built: state::state_file::Built,
}

/// The preflight of a run, under the claim and the lock of the prune and before the mark, on its
/// targets alone, so no file of this node changes until the mark:
///
/// 1. N, the copy of the ledger of this node, with the node mark: from the line of the mark of an
///    earlier run of this archive where it holds one, `line`, and else from the copy. Then the stub
///    zones, over N.
/// 2. The look at the witness of this node, from a copy of the state file, and the audit rows of
///    its open entries in N where the ledger of the node is damaged.
/// 3. The settle and the preview of the merge, the thaws and the frozen journals.
/// 4. The build of the state file, by the decision, with the witness of the node in it.
/// 5. L, the ledger that the restore puts in place: the staged one of an archive that carries
///    one, and else N, which then lies in the staging directory as the ledger file of the state root. Its era
///    moves, and the merge writes its mark.
/// 6. The merge into the build, after the settle of its open entries by N and the prunes.
/// 7. L closed with its log folded into its file, and the build checked and renamed.
///
/// It prints its lines, and a refusal prints each settle that stands first.
pub(super) fn preflight(
    roots: &Roots,
    (pinned, staged): (&state::backup::PinnedRoot, &state::backup::Staged),
    (copy, keys): (Option<&state::SerialWitness>, &Keys),
    (now, line, run): (i64, Option<state::NodeMark>, super::restore::Run),
    report: &mut dyn std::io::Write,
) -> Result<Preflown, String> {
    let state_root = &roots.state.path;
    let carries = super::restore::carries_ledger(&staged.manifest);
    let node_at = match carries {
        true => scratch(staged, "ledger-node")?,
        false => staged.directory.path().join("state"),
    };
    let files = scratch(staged, "ledger-files")?;
    let node = state::ControlStore::node_copy(state_root, (&node_at, &files)).map_err(|error| {
        format!("the ledger of this state root cannot be read: {error}. Nothing was replaced")
    })?;
    if !carries {
        kept_ledger_checked(&node)?;
    }
    // The stub zones that hold the journal of a primary first, over N: the refusals of the witness
    // below name journal commands, which take no stub.
    super::restore_zones::stubs_at_restore(roots, (staged, &node_at), run, report)?;
    let mark = mark_by(roots, line, node.mark);
    let unknown = mark == state::NodeMark::Unknown;
    let put_back = match carries {
        true => Some(
            state::ControlStore::open(&staged.directory.path().join("state"))
                .map_err(|error| format!("this archive's command log cannot be opened: {error}"))?,
        ),
        false => None,
    };
    let lost = copy.is_none() && keys.known();
    let decide = |here: &state::WitnessHere| decided_with(here, (false, lost), now);
    let here = state::state_file::restore_preview(
        pinned,
        staged.accounts().is_some(),
        &scratch(staged, "witness-run")?,
        mark != state::NodeMark::Known(None),
        &decide,
    )
    .map(|(_, here)| with_loss(here, lost))
    .map_err(|error| {
        format!(
            "{}. Nothing was replaced",
            super::restore_lines::unread_refusal_under(&error, run)
        )
    })?;
    let absent = matches!(here, state::WitnessHere::Absent);
    if let state::WitnessHere::Store { store, .. } = &here {
        let open: Vec<[u8; 16]> = store
            .open_applied()
            .map_err(|error| format!("{error}. Nothing was replaced"))?
            .iter()
            .map(|entry| entry.command)
            .collect();
        node.audits_of(&open).map_err(|error| {
            format!("the ledger of this state root cannot be read: {error}. Nothing was replaced")
        })?;
    }
    let word = |apex: &[u8], own: Option<&[u8; 32]>| keys.word(apex, own);
    let signing = keys.signing(&staged.manifest, &word);
    let restore = config::WitnessRestore {
        state_root,
        ledger: &node.store,
        copy,
        signing,
        now: UnixSeconds::new(now),
    };
    let ledger = put_back.as_ref().unwrap_or(&node.store);
    let preflight = restore
        .preflight_on(
            ledger,
            here,
            unknown,
            &scratch(staged, "witness-preflight")?,
        )
        .map_err(|refused| refused_with_lines(refused, run))?;
    let signed_line = judged(roots, staged, (&node_at, run), (&preflight, keys))?;
    let witness = kept_or_lost(preflight.decision(UnixSeconds::new(now)), unknown, now);
    let accounts = staged.accounts();
    let query_log_part = staged.query_log_part();
    let sources = state::state_file::BuildSources {
        accounts: accounts.as_deref(),
        witness,
        query_log: super::restore_query_log::query_log_source(
            staged.places_tree(),
            query_log_part.as_deref(),
        ),
    };
    let build =
        state::state_file::restore_build(state_root, state_root, &sources).map_err(|error| {
            format!(
                "{}. Nothing was replaced",
                super::restore_lines::unread_refusal_under(&error, run)
            )
        })?;
    ledger.advance_record_change_era().map_err(|error| {
        format!("{error}, in the ledger that the restore puts in place. Nothing was replaced")
    })?;
    let merging = config::WitnessRestore {
        state_root: build.folder(),
        ledger,
        copy,
        signing,
        now: UnixSeconds::new(now),
    };
    let mut restored = merging
        .merge_built(&node.store)
        .map_err(|refused| refused_with_lines(refused, run))?;
    restored.signed_line = signed_line;
    if absent && let Some(state::WitnessFound::Lost { moved }) = &restored.found {
        restored.found = Some(state::WitnessFound::Unowned {
            moved: moved.clone(),
        });
    }
    let folded = match put_back {
        Some(put_back) => put_back.close(),
        None => node.store.close(),
    };
    folded.map_err(|error| {
        format!(
            "the ledger that the restore puts in place could not be written whole in the staging \
             directory, a folder in the state root that the restore removes ({error}). Nothing was \
             replaced. Run the restore again"
        )
    })?;
    let ledger = match carries {
        true => staged.directory.path().join("state"),
        false => node_at.clone(),
    };
    super::restore::restore_step("before the build is placed")?;
    let built = state::state_file::restore_built(build, &ledger.join(state::STATE_FILE)).map_err(
        |error| {
            format!("the build of the state file does not check: {error}. Nothing was replaced")
        },
    )?;
    Ok(Preflown {
        node_at,
        mark,
        restored,
        built,
    })
}

/// The rows of the serial witness under `state_root`, and whether its history was lost. `None` where
/// no part reads.
pub(super) fn rows_at(
    state_root: &Path,
) -> Result<Option<(state::WitnessRows, bool)>, state::StoreError> {
    Ok(match state::SerialWitness::look(state_root)? {
        state::WitnessLook::Store { rows, file } => Some((rows, file.history_lost.is_some())),
        _ => None,
    })
}

/// `here` as the restore takes it: a node with no witness has lost one where `lost` says that a key
/// file, here or in the archive, tells of a signed zone and that the archive has no witness either.
/// The part then comes back with the marks of a lost history and of lost facts of the signing.
pub(super) fn with_loss(here: state::WitnessHere, lost: bool) -> state::WitnessHere {
    match here {
        state::WitnessHere::Absent if lost => state::WitnessHere::Lost {
            problem: String::from(
                "a key file of a signed zone is here or in the archive, and no serial witness says \
                 which zones were served signed",
            ),
        },
        here => here,
    }
}

/// [`config::decided_here`] of [`with_loss`]. `witnessed` says whether the restore leaves a witness
/// where the node has none.
pub(super) fn decided_with(
    here: &state::WitnessHere,
    (witnessed, lost): (bool, bool),
    now: i64,
) -> state::state_file::RestoreWitness {
    let at = UnixSeconds::new(now);
    match here {
        state::WitnessHere::Absent if lost => state::state_file::RestoreWitness::Lost { at },
        here => config::decided_here(here, witnessed, at),
    }
}

/// `decided`, the decision of the restore for the witness, with a kept witness taken as lost at
/// `now` where `unknown` says that the node mark did not read: a witness can then have existed, so
/// the part comes back with the mark of a lost history. A preview and a run decide so alike.
pub(super) fn kept_or_lost(
    decided: state::state_file::RestoreWitness,
    unknown: bool,
    now: i64,
) -> state::state_file::RestoreWitness {
    match decided {
        state::state_file::RestoreWitness::Kept if unknown => {
            state::state_file::RestoreWitness::Lost {
                at: tadoru_core::UnixSeconds::new(now),
            }
        }
        decided => decided,
    }
}

/// The refusal of the witness as the restore says it: each settle that stands first, then the
/// refusal with its way out, the one that is open under a mark where `run` stands under one.
fn refused_with_lines(refused: config::WitnessRestoreRefused, run: super::restore::Run) -> String {
    let mut lines = refused.lines();
    let refusal = lines.pop().unwrap_or_default();
    super::print_lines(&lines);
    match run.marked() {
        true => super::restore_takeover::witness_under_a_mark(&refused.error).unwrap_or(refusal),
        false => refusal,
    }
}

/// The ledger here, which a restore of an archive with no ledger keeps, from its copy `node`: it
/// reads whole, and the era of its record changes can move.
fn kept_ledger_checked(node: &state::NodeCopy) -> Result<(), String> {
    if let state::NodeLedger::Damaged { problem } = &node.ledger {
        return Err(format!(
            "this archive carries no ledger, so the restore keeps the one here, and that one does \
             not read: {problem}. Nothing was replaced"
        ));
    }
    node.store.check_record_change_era().map_err(|error| {
        format!(
            "{error}, in the ledger of this state root, which a restore of this archive keeps, \
             because the archive carries none. Nothing was replaced. Restore an archive that \
             carries a ledger"
        )
    })?;
    Ok(())
}

/// The thaws of the restored revision and the frozen journals, judged against the rows after the
/// restore from the ledgers of the preflight: L, the ledger that the restore puts in place, and
/// N, the copy of the ledger of this node at `node_at`. It prints the lines of the preflight, and
/// gives the line of the signed zones that a lost history stops, for the lines of the merge.
fn judged(
    roots: &Roots,
    staged: &state::backup::Staged,
    (node_at, run): (&Path, super::restore::Run),
    (preflight, keys): (&config::WitnessPreflight, &Keys),
) -> Result<Option<String>, String> {
    let put_back = match super::restore::carries_ledger(&staged.manifest) {
        true => staged.directory.path().join("state"),
        false => node_at.to_path_buf(),
    };
    let unheld = unheld_thaws(
        roots,
        &put_back,
        node_at,
        staged.manifest.revision.value(),
        (run, keys),
    );
    super::print_lines(&preflight.lines());
    if !unheld.is_empty() {
        let refused: Vec<String> = unheld.into_iter().map(|(_, refusal)| refusal).collect();
        return Err(refused.join("\n"));
    }
    // Each secondary zone of the restored revision transfers again, whatever the witness holds.
    let restored = put_back_revision(roots, staged, preflight);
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
        super::print_lines(&keys.hold_lines(preflight, &restored, &roots.state.path));
        let manager = match no_manager() {
            true => None,
            false => ConfigManager::open_beside_ledger_at(roots, node_at).ok(),
        };
        let refused: Vec<String> =
            config::frozen_past_restore(&roots.state.path, &restored, preflight, manager.as_ref())
                .iter()
                .map(|refusal| match run.marked() {
                    true => super::restore_takeover::frozen_under_a_mark(refusal, manager.as_ref()),
                    false => refusal.line_for(manager.as_ref()),
                })
                .collect();
        if !refused.is_empty() {
            return Err(refused.join("\n"));
        }
        return Ok(preflight.signed_line(&restored));
    }
    Ok(None)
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
/// archive of another revision, or a machine with no journal of the zone. While the mark of a
/// restore stands no start runs, and the words follow `run` ([`thaw_refusal`]).
pub(super) fn unheld_thaws(
    roots: &Roots,
    put_back: &Path,
    here: &Path,
    revision: u64,
    (run, keys): (super::restore::Run, &Keys),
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
        return unread(config::CommandError::Invalid(
            settings::ConfigError::invalid(
                put_back,
                "generation",
                String::from("a record that does not read, for a test"),
            ),
        ));
    }
    let unheld = match ConfigManager::open_beside_ledger_at(roots, here).and_then(|here| {
        ConfigManager::open_beside_ledger_at(roots, put_back).and_then(|manager| {
            manager
                .stopped()
                .unheld_thaws_of(Revision::new(revision), &keys.given(here))
        })
    }) {
        Ok(unheld) => unheld,
        Err(error) => return unread(error),
    };
    unheld
        .into_iter()
        .map(|(zone, start)| {
            let refusal = thaw_refusal(&zone, revision, &start, run, &roots.state.path);
            (Some(zone), refusal)
        })
        .collect()
}

/// The refusal of a restore whose revision `revision` thaws `zone` and no journal here holds the
/// thaw, with its way out, by the run and by what a `start` here does with it: a first run starts
/// first where that start appends the thaw. Where that start leaves it, the operator first corrects
/// what keeps it. Else the run restores an archive of another revision. Under the mark of its own earlier run no start runs, so a run
/// again says what not to do and to replace that restore with an archive of another revision, or,
/// in a state root of the layout of a build before the state file, which no run here replaces, to
/// restore into an empty state root. A run that replaces the restore of another archive takes an
/// archive of another revision, since no start runs under that mark. The same words serve the
/// revision of the restore that a waiting thaw refuses after the files, which a build before this
/// check could reach.
pub(super) fn thaw_refusal(
    zone: &zone::ZoneId,
    revision: u64,
    start: &config::UnheldThaw,
    run: super::restore::Run,
    state_root: &Path,
) -> String {
    use super::restore::Run;
    use config::UnheldThaw;
    let older = || {
        state::backup::PinnedRoot::open(state_root)
            .ok()
            .and_then(|root| state::older_build::layout_left(&root).ok().flatten())
            .is_some()
    };
    let unheld = format!(
        "zone {zone}: revision {revision}, which this restore puts back, thaws the zone, and the \
         journal here does not hold that thaw, so the restore cannot record its revision, and no \
         start runs while the restore is unfinished"
    );
    match (run, start) {
        (Run::Again, _) if older() => format!(
            "{unheld}. This state root is of the layout of a build before the state file, so no \
             run here can replace that restore. Instead, {}",
            super::restore_takeover::EMPTY_ROOT
        ),
        (Run::Again, _) => format!(
            "{unheld}. Keep the server stopped, and do not delete {} by hand: a start would then \
             take the configuration files from before the restore as edits. Replace that restore \
             with an archive whose active revision does not need that thaw: tadoru restore \
             <archive> --replace-unfinished, first without --yes. Where no such archive is at \
             hand, {}",
            state::backup::unfinished_path(state_root).display(),
            super::restore_takeover::EMPTY_ROOT
        ),
        (Run::Takeover, _) => format!(
            "zone {zone}: revision {revision} of this archive thaws the zone, and the journal of \
             the zone here does not hold that thaw, and no start runs under the mark of the \
             unfinished restore here to append it, so the restore could not record its revision. \
             Replace that restore with an archive whose active revision does not need that thaw, \
             with --replace-unfinished. Where no such archive is at hand, {}. {}",
            super::restore_takeover::EMPTY_ROOT,
            super::restore_takeover::TAKEOVER_STAYS
        ),
        (Run::First, UnheldThaw::Left(left)) => format!(
            "zone {zone}: revision {revision} of this archive thaws the zone, and its journal here \
             does not hold that thaw yet, so the restore could not record its revision, and {left}. \
             Once a start appended the thaw, stop the server and restore. Nothing was replaced"
        ),
        (Run::First, UnheldThaw::Appended(_)) => format!(
            "zone {zone}: revision {revision} of this archive thaws the zone, and its journal here \
             does not hold that thaw yet, so the restore could not record its revision. Start the \
             server first, so that it appends the thaw, then restore. Nothing was replaced"
        ),
        (Run::First, UnheldThaw::Never) => format!(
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

/// The directory of the revision that `staged` puts back, as the restore stages it.
pub(super) fn restored_directory(staged: &state::backup::Staged) -> PathBuf {
    config::Generations::new(&staged.directory.path().join("state"))
        .directory(staged.manifest.revision)
}
