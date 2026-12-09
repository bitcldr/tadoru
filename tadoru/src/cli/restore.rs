//! `tadoru restore`: an archive staged and held to the state root here, its preview, and the run
//! with `--yes` that puts its files in place and records the revision of the restore.

use super::archive::read_passphrase;
use super::config_command::setting_off_line;
use super::restore_usable::usable;
use super::restore_zones::{
    Judged, frozen_at_restore, frozen_preview, places_readable, stubs_at_restore, stubs_preview,
};
use super::{
    ConfigManager, Owner, Path, PathBuf, Payload, RESTORE_WAY_OUT, Roots, claim_or_make, open_made,
    print_lines, restore_witness, skipped_names, skipped_names_at_restore,
};

/// Put an archive back.
///
/// It stages, checks every file against the manifest, says what it is about to
/// replace, and only then writes. A restore replaces rather than merges: two
/// configurations mixed together is a third that nobody chose.
// The tests call it. `tadoru restore` calls [`restore_checking`], with its flag.
#[cfg(test)]
pub(super) fn restore(
    roots: &Roots,
    archive: &Path,
    passphrase_file: Option<&Path>,
    yes: bool,
    version: &str,
) -> Result<(), String> {
    restore_reporting(
        roots,
        archive,
        passphrase_file,
        yes,
        version,
        &mut std::io::stdout(),
    )
}

/// [`restore`], with what it says of the records of DNS-01 challenges written to `report`.
#[cfg(test)]
pub(super) fn restore_reporting(
    roots: &Roots,
    archive: &Path,
    passphrase_file: Option<&Path>,
    yes: bool,
    version: &str,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let refuse = state::backup::WithoutMac::Refuse;
    restore_checking(
        roots,
        archive,
        passphrase_file,
        yes,
        version,
        refuse,
        report,
    )
}

/// [`restore_reporting`], where `without_mac` says whether a passphrase takes an archive that
/// carries no MAC: `tadoru restore --without-mac`.
///
/// It runs its steps in order, each named for what it leaves done. A dry run stops at the dry run
/// of the serial witness, and a run with `--yes` goes on to the mark, the files and the revision.
pub(super) fn restore_checking(
    roots: &Roots,
    archive: &Path,
    passphrase_file: Option<&Path>,
    yes: bool,
    version: &str,
    without_mac: state::backup::WithoutMac,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    // Bound whole: the state root, the lock of the accounts and the claim are held to the return.
    let claimed = claimed(roots)?;
    let mut staged = staged_archive(archive, passphrase_file, version, without_mac, report)?;
    let retry = mark_checked(&claimed.pinned, &staged, roots)?;

    // Intact is not the same as usable. The checksums say the archive is what it was
    // written as; these say the server can run on it. A configuration file that will
    // not parse, or a database this build cannot read, is refused here rather than
    // after it has replaced a working installation. Found by review.
    #[cfg(test)]
    STAGED_HOOK.with(|hook| {
        if let Some(run) = hook.borrow_mut().take() {
            run(&staged.directory.path().join("state"));
        }
    });
    let (query_log, query_log_lines) =
        query_log_planned(&mut staged, &claimed.pinned, roots, yes, report)?;
    warnings_reported(&staged, report)?;
    // The copy of the serial witness, which the restore merges and puts in no place. It opens once,
    // from its manifest entry alone, and before anything else opens it.
    let copy = restore_witness::copy_of(&staged)?;
    let at = state::backup::now().value();
    // A dry run copies the ledgers first, so the plan of the times reads their marks from the
    // copies and opens no ledger of the node.
    let dry = match yes {
        true => None,
        false => Some(restore_witness::dry_copies(roots, &staged)?),
    };
    let witnessed = WitnessRead {
        staging: staged.directory.path(),
        marks: restore_witness::marks(roots, &staged, dry.as_ref()),
        copy: copy.is_some(),
        now: at,
    };
    let (times, here) = times_planned(&claimed.pinned, staged.accounts().is_some(), &witnessed)?;
    let blockers = sweep_listed(&staged, roots, (&claimed.pinned, &times), yes)?;
    // The act of the plan on the state file, which the lines of the run say from here: the preflight
    // plans it again, and says the act that it does where its decision plans another.
    let early = times.emptying().map(|planned| planned.emptying.clone());
    let named = refusals_named(&staged, &claimed.pinned, roots, (yes, times), report)?;
    // The archive carries no journal, so a zone frozen here stays frozen over the restore: the
    // projection would leave its files in the config root while the restored revision serves
    // others, and a zone that the archive lacks would come back frozen with no files to thaw. A
    // zone that a thaw can take refuses the restore before any file of the installation is
    // replaced. Every other frozen journal is named, and the restore goes on, because no thaw takes
    // it. A dry run names each frozen journal after its plan, judged as the run judges it, over the
    // scratch copy of the ledger that its dry run of the witness settled, so it opens no database
    // of the node.
    if !yes {
        let checked = DryRun {
            blockers: &blockers,
            query_log: query_log.as_ref(),
            named: &named,
            retry,
        };
        let witness = (dry, here);
        return dry_run(roots, &staged, copy.as_ref(), at, witness, &checked, report);
    }
    // Whether the ledger here stays, which an archive with no ledger keeps. The check above held it
    // to a regular file.
    let keeps_ledger = !carries_ledger(&staged.manifest) && matches!(named.ledger_here, Ok(true));
    // Bound by name, not to `_`, so the lock of the prune is held to the return.
    let prune = prune_held(roots)?;

    if keeps_ledger {
        kept_ledger_checked(roots)?;
    }

    // The plan of the times read the witness for its preview alone. The preflight reads it again,
    // after the finish of a publication that waits, and decides.
    drop(here);
    let (here, witness) = preflighted(
        roots,
        &claimed,
        &staged,
        copy.as_ref(),
        (at, retry, early.as_ref()),
        report,
    )?;
    marked(&claimed.pinned, archive, &staged, &query_log_lines, report)?;
    files_placed(
        &claimed.pinned,
        (&claimed.accounts, prune.as_ref()),
        &staged,
        query_log.as_ref(),
        witness,
    )?;
    era_moved(roots, &staged, keeps_ledger)?;
    let restored_witness = witness_merged(roots, copy.as_ref(), here, at, report)?;
    let manager = manager_opened(roots, &restored_witness, at)?;
    let revision = revision_recorded(&manager, roots, &staged, report)?;
    // The ledger that the reconcile read stays open until the mark goes.
    let _ledger = reconciled(&manager, roots, revision, report)?;

    // Last, so everything before it is done. A failure here leaves a server that
    // refuses to start and an archive that finishes the job when it is run again,
    // which is the safe way round.
    state::backup::mark_finished(&claimed.pinned).map_err(|error| {
        format!("the restore finished and the mark it left could not be cleared: {error}")
    })?;
    Ok(())
}

/// What a restore holds from its claim until it returns: the state root, held open, the lock of
/// the accounts, and the claim of the state root. They drop in this order, the order of the fields.
struct Claimed {
    /// The state root, held open with no link followed. The mark, the preflight, the sweep and the
    /// restored files go through it.
    pinned: state::backup::PinnedRoot,
    /// The hold of the accounts, which the empty of the times of records passes to a salvage.
    accounts: state::auth_lock::AuthLock,
    _claim: Owner,
}

/// The claim of the state root, the lock of the accounts, and the state root held open.
fn claimed(roots: &Roots) -> Result<Claimed, String> {
    // The lock of an older build first, before anything opens, makes or narrows a root: its
    // refusal changes nothing. The claim looks again.
    state::owner::refuse_older(&roots.state.path).map_err(|error| error.to_string())?;
    // A state root that is there is opened first, with no link followed, before a root is made or
    // the lock is taken. As root, it refuses a state root that another user owns, and so it makes
    // nothing there: a lock file or a root that root made would be root's, and the server could not
    // open it. Review found the lock made before the refusal.
    let pinned = match std::fs::symlink_metadata(&roots.state.path) {
        Ok(_) => Some(
            state::backup::PinnedRoot::open(&roots.state.path)
                .map_err(|error| error.to_string())?,
        ),
        Err(_) => None,
    };
    // The directories first, then the lock. A restore is the one command whose
    // whole point is that the state root may not be there, and the lock lives in it.
    config::make_roots(roots).map_err(|error| error.to_string())?;
    let _claim = claim_or_make(roots, RESTORE_WAY_OUT)?;
    // The gate and the lock of the accounts, exclusive, right after the claim and until the
    // restore returns (`Claimed` holds them), so the order is the claim, then these, then the lock
    // of the prune. A preview takes them too. An account command holds the lock shared for its
    // whole run, and a change that it made during the staging or the checks would go when the files
    // are replaced, so this waits for one that runs. The gate keeps a new one out while this waits.
    // Nothing until the restore returns starts another process, which would keep them past this
    // one.
    let accounts = accounts_lock(roots, "restore", |waiting| {
        state::auth_lock::AuthLock::take_waiting(&roots.state.path, waiting)
    })?;
    restore_step("after the claim")?;
    // The state root, held open with no link followed. The mark, the preflight, the sweep and the
    // restored files go through it, so a state root swapped for a link since it was opened sends
    // none of them into the link's target. A state root that the restore made is opened now, after
    // its claim.
    let pinned = match pinned {
        Some(pinned) => pinned,
        None => {
            state::backup::PinnedRoot::open(&roots.state.path).map_err(|error| error.to_string())?
        }
    };
    Ok(Claimed {
        pinned,
        accounts,
        _claim,
    })
}

/// The archive staged, with the line of the revision that it holds and the line of a MAC that
/// nothing checked. The passphrase is read here, and drops once the stage is made.
fn staged_archive(
    archive: &Path,
    passphrase_file: Option<&Path>,
    version: &str,
    without_mac: state::backup::WithoutMac,
    report: &mut dyn std::io::Write,
) -> Result<state::backup::Staged, String> {
    let passphrase = read_passphrase(passphrase_file)?;
    let staged = state::backup::stage_with(archive, version, passphrase.as_ref(), without_mac)
        .map_err(|error| error.to_string())?;

    println!(
        "{} holds revision {}, written by version {}",
        archive.display(),
        staged.manifest.revision,
        staged.manifest.version
    );
    let unchecked = match staged.checked {
        state::backup::Checked::Mac => None,
        state::backup::Checked::NoPassphrase => Some(
            "no passphrase was given, so nothing checked the MAC of this archive, and its files \
             are taken as they are",
        ),
        state::backup::Checked::NoMac => Some(
            "this archive carries no MAC, so nothing checked that its files are as they were \
             written",
        ),
    };
    if let Some(line) = unchecked {
        writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))?;
    }
    Ok(staged)
}

/// The mark of an unfinished restore here, held to the archive, and whether the mark that stands
/// is the mark of this archive: a run again of a restore that did not finish.
fn mark_checked(
    pinned: &state::backup::PinnedRoot,
    staged: &state::backup::Staged,
    roots: &Roots,
) -> Result<bool, String> {
    // A mark from another archive means a restore of something else started here and
    // did not finish. Finishing it with this archive would leave the files of this
    // one beside whatever of the other one this does not carry, and would clear the
    // mark that said so. Checked before the listing, so a dry run says it too. Found
    // by review.
    state::backup::mark_allows(pinned, &staged.manifest, &staged.sealed)
        .map_err(|error| error.to_string())?;
    // A mark that stands here now is the mark of this archive: a run of a restore that did not
    // finish, which skips the refusals of the stub zones.
    let retry = state::backup::unfinished(&roots.state.path);
    Ok(retry)
}

/// The plan of the query log of the archive, or none where a dry run holds it back, and the lines
/// that say what it does, which a dry run prints now.
fn query_log_planned(
    staged: &mut state::backup::Staged,
    pinned: &state::backup::PinnedRoot,
    roots: &Roots,
    yes: bool,
    report: &mut dyn std::io::Write,
) -> Result<(Option<state::backup::QueryLogPlan>, Vec<String>), String> {
    // The query log of the archive goes only into the state root. The plan reads the state root and
    // writes nothing, before `usable`, so a log that it leaves out is neither probed nor named. A
    // refusal names its way out, and stops the run with --yes before its mark. A log that the plan
    // leaves out stays in the archive, and the query log here stays as it is.
    let storage = restored_storage(staged)?;
    let query_log = state::backup::plan_query_log(staged, pinned, &roots.runtime.path, storage)
        .map_err(|error| error.to_string());
    let query_log = match query_log {
        Ok(plan) => Some(plan),
        Err(refusal) if yes => return Err(refusal),
        Err(refusal) => {
            writeln!(report, "with --yes, {refusal}")
                .map_err(|error| format!("the preview failed: {error}"))?;
            staged.hold_back_query_log();
            None
        }
    };
    // What the plan says, which a dry run prints now, and a run with --yes after its mark, so no
    // line says that a restore goes on that a later check refuses.
    let query_log_lines = query_log_lines(query_log.as_ref());
    if !yes {
        for line in &query_log_lines {
            writeln!(report, "{line}").map_err(|error| format!("the preview failed: {error}"))?;
        }
    }
    Ok((query_log, query_log_lines))
}

/// The warnings of the archive, and the line of the secrets that stay sealed in it.
fn warnings_reported(
    staged: &state::backup::Staged,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    // A warning of the archive goes in the report, because no log is open while a restore runs.
    // The preview prints it too.
    for warning in usable(staged)? {
        writeln!(report, "{warning}").map_err(|error| format!("the report failed: {error}"))?;
    }
    if !staged.sealed.is_empty() {
        println!(
            "{} secrets stay in the archive, because no passphrase opened them",
            staged.sealed.len()
        );
    }
    Ok(())
}

/// What the restore replaces and what it deletes, and the entries that stop its sweep: a refusal
/// with `--yes`, and their lines in a dry run. It gives back those entries.
fn sweep_listed(
    staged: &state::backup::Staged,
    roots: &Roots,
    (pinned, times): (&state::backup::PinnedRoot, &TimesPlan),
    yes: bool,
) -> Result<Vec<PathBuf>, String> {
    let replacing = state::backup::would_replace(staged, &roots.state.path);
    print_lines(&listing("this replaces", &replacing, ("file", "files")));
    if replacing.is_empty() {
        println!("nothing here will be replaced");
    }
    // What goes, as well as what is replaced. The sweep removes whatever the archive
    // does not carry from the directories it owns, and the preview used to say nothing
    // about those: an operator saw the replacements and not the deletions. Found by
    // review.
    print_lines(&deletion_lines(
        staged,
        &roots.state.path,
        times.emptying(),
    )?);
    // The accounts of the archive, where this run opened them: no file of the archive carries
    // them in place, so the list of the files that it replaces does not name them.
    if staged.accounts().is_some() {
        println!(
            "it puts the accounts of the archive in place of those in {}, and ends the sessions \
             of the archive",
            roots.state.path.join(state::publish::FILE).display()
        );
    }
    // An entry that is neither a file nor a directory, in a directory that goes, stops the
    // restore before its mark and before anything is removed, and the preview names it. Review
    // found the restore stopped after the sweep, at each run of the same archive.
    let blockers = state::backup::sweep_blockers(staged, pinned)
        .map_err(|error| format!("what a restore would delete cannot be read: {error}"))?;
    if let Some(refusal) = blocked_restore(&blockers) {
        if yes {
            return Err(refusal);
        }
        print_lines(&blocker_lines(&blockers));
        println!("with --yes, {refusal}");
    }
    Ok(blockers)
}

/// What a restore finds of the times of records before its mark: the names of the state file that
/// stand as no regular file, and else what the empty after the mark does, or why it would refuse.
pub(super) struct TimesPlan {
    blockers: Vec<PathBuf>,
    /// `None` where a blocker stands, which refuses the restore first. The error is the refusal.
    emptying: Option<Result<state::state_file::Planned, String>>,
}

impl TimesPlan {
    /// What the empty does, where it would not refuse.
    pub(super) fn emptying(&self) -> Option<&state::state_file::Planned> {
        self.emptying
            .as_ref()
            .and_then(|emptying| emptying.as_ref().ok())
    }
}

/// The plan of the times of records under the pinned state root, read before anything prints, so
/// the preview and the refusals read one plan.
pub(super) fn times_planned(
    pinned: &state::backup::PinnedRoot,
    accounts: bool,
    witnessed: &WitnessRead<'_>,
) -> Result<(TimesPlan, Option<state::WitnessHere>), String> {
    // A name of the state file that stands as no regular file, such as a directory or a link, which
    // the open of the part that the restore empties after the mark refuses. Then the checks of
    // that empty, on a copy of the file in a scratch directory, so no file of the state root
    // changes: a file that is not the state file of this build, such as a file of another program,
    // one that is no database, or one that a later build wrote, refuses, and a part that does not
    // read is made again. Where `accounts` says that the archive puts its accounts in place of
    // those here, accounts here that do not read are no refusal: the salvage takes the archive's.
    let blockers = state::backup::record_times_blockers(pinned)
        .map_err(|error| format!("what a restore would empty cannot be read: {error}"))?;
    // The witness of the node, read from the same copy of the file, gives the decision that the
    // plan reads: the run decides again after its preflight.
    let (here_marked, put_back_marked) = witnessed.marks;
    let leaves_witness = witnessed.copy || put_back_marked;
    let decide =
        |here: &state::WitnessHere| config::decided_here(here, leaves_witness, witnessed.now);
    let (emptying, here) = match blockers.is_empty() {
        false => (None, None),
        true => match state::state_file::restore_preview(
            pinned,
            accounts,
            witnessed.staging,
            here_marked,
            &decide,
        ) {
            Ok((planned, here)) => (Some(Ok(planned)), Some(here)),
            Err(error) => (Some(Err(unread_refusal(&error))), None),
        },
    };
    Ok((TimesPlan { blockers, emptying }, here))
}

/// What the plan of the times reads to decide for the serial witness, as the preflight decides: the
/// staging directory of the restore, where the copy of the part of the node goes, the mark
/// `witness_since` here and in the ledger that the restore puts in place, whether the archive
/// carries a copy of the witness, and the time of the restore.
pub(super) struct WitnessRead<'a> {
    pub(super) staging: &'a Path,
    pub(super) marks: (bool, bool),
    pub(super) copy: bool,
    pub(super) now: i64,
}

/// What the checks before the mark found, past the sweep, which the dry run reads.
struct Named {
    /// Whether the ledger here is a regular file, or why it refuses the restore.
    ledger_here: Result<bool, String>,
    /// The names of the times of records that stand as no file.
    times_blockers: Vec<PathBuf>,
    /// Why the empty of the times of records would refuse the state file that stands, if it would.
    times_unread: Option<String>,
    /// The side files of a database that stand as no file.
    side_blockers: Vec<PathBuf>,
    /// The record of the lists that a pass owes, where it stands as no file.
    pending_blockers: Vec<PathBuf>,
}

/// The ledger here and the entries that the deletes before the mark cannot remove: each a refusal
/// with `--yes`, and named in a dry run. Then the line of the config root that the restore writes.
fn refusals_named(
    staged: &state::backup::Staged,
    pinned: &state::backup::PinnedRoot,
    roots: &Roots,
    (yes, times): (bool, TimesPlan),
    report: &mut dyn std::io::Write,
) -> Result<Named, String> {
    // The ledger here, which the check of the frozen zones opens and a restore of an archive with
    // no ledger keeps: its three files are each a regular file of one name, or not there. A link,
    // anything else, or a second name would take those opens and writes to a file that is not the
    // state root's alone, so it refuses the restore, for every archive, before the mark, and the
    // preview names it. Every store also opens with no link followed (`state::open`). Review found
    // the open of the frozen zones following a link.
    let ledger_here = ledger_here(&roots.state.path);
    if let Err(refusal) = &ledger_here {
        if yes {
            return Err(refusal.clone());
        }
        reported(report, &format!("with --yes, {refusal}"))?;
    }
    // A name of the state file that stands as no regular file: it refuses the restore before the
    // mark, and the preview names it.
    let TimesPlan {
        blockers: times_blockers,
        emptying,
    } = times;
    refused_or_named(
        yes,
        times_refusal(&times_blockers),
        &listing(
            "the times of records cannot be emptied beside",
            &times_blockers,
            (
                "entry that is no regular file",
                "entries that are no regular file",
            ),
        ),
        report,
    )?;
    // A state file that the empty after the mark refuses: it refuses the restore before the mark,
    // and the preview names it.
    let times_unread = emptying.and_then(Result::err);
    refused_or_named(
        yes,
        times_unread.clone(),
        &[format!(
            "the times of records cannot be emptied in {}",
            pinned.path().join(state::publish::FILE).display()
        )],
        report,
    )?;
    // The side files of each database that the restore puts in place: one that is no file, such as
    // a directory, cannot be removed before the database goes in, so it refuses the restore before
    // the mark, and the preview names it.
    let side_blockers = state::backup::database_side_blockers(staged, pinned)
        .map_err(|error| format!("what a restore would delete cannot be read: {error}"))?;
    refused_or_named(
        yes,
        side_refusal(&side_blockers),
        &entry_blocker_lines(&side_blockers),
        report,
    )?;
    // The same for the record of the lists that a pass of the watcher owes.
    let pending_blockers = state::backup::pending_lists_blockers(pinned)
        .map_err(|error| format!("what a restore would delete cannot be read: {error}"))?;
    refused_or_named(
        yes,
        pending_refusal(&pending_blockers),
        &entry_blocker_lines(&pending_blockers),
        report,
    )?;
    reported(
        report,
        &format!(
            "and it writes {} from the restored configuration",
            roots.config.path.display()
        ),
    )?;
    Ok(Named {
        ledger_here,
        times_blockers,
        times_unread,
        side_blockers,
        pending_blockers,
    })
}

/// A line of the preview in `report`.
fn reported(report: &mut dyn std::io::Write, line: &str) -> Result<(), String> {
    writeln!(report, "{line}").map_err(|error| format!("the preview failed: {error}"))
}

/// The `refusal` of some blockers, where there is one: the restore stops with `--yes`, and a dry
/// run says `lines`, which name each of them, and what `--yes` refuses.
fn refused_or_named(
    yes: bool,
    refusal: Option<String>,
    lines: &[String],
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    if let Some(refusal) = refusal {
        if yes {
            return Err(refusal);
        }
        for line in lines {
            reported(report, line)?;
        }
        reported(report, &format!("with --yes, {refusal}"))?;
    }
    Ok(())
}

/// What the dry run reads of the checks before it.
struct DryRun<'a> {
    /// The entries that stop the sweep.
    blockers: &'a [PathBuf],
    /// The plan of the query log, or none where the run with `--yes` refuses it.
    query_log: Option<&'a state::backup::QueryLogPlan>,
    /// What the checks past the sweep found.
    named: &'a Named,
    /// Whether the mark that stands is the mark of this archive.
    retry: bool,
}

/// The dry run: the serial witness on scratch copies, the stub zones and the frozen journals as
/// the run with `--yes` judges them, and the line that nothing was replaced.
fn dry_run(
    roots: &Roots,
    staged: &state::backup::Staged,
    copy: Option<&state::SerialWitness>,
    at: i64,
    (dry, here): (
        Option<restore_witness::DryStart>,
        Option<state::WitnessHere>,
    ),
    checked: &DryRun<'_>,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let DryRun {
        blockers,
        query_log,
        named,
        retry,
    } = checked;
    // The dry run of the serial witness, on scratch copies of its stores, while the claim of
    // the state root holds every writer of them off.
    restore_step("before the dry run")?;
    // A place of a journal that does not read stops the run with `--yes` before every check below,
    // so the dry run names that refusal alone, and none that `--yes` does not give.
    if let Err(refusal) = places_readable(roots) {
        reported(
            report,
            &format!("with --yes, this restore is refused: {refusal}"),
        )?;
        return reported(
            report,
            "nothing was replaced. Run it again with --yes to do it",
        );
    }
    let dry = dry.ok_or("the dry run of the serial witness made no copies")?;
    let preview = restore_witness::preview(roots, staged, copy, at, dry, here)?;
    // The stub zones first, as the run with `--yes` judges them before the serial witness and
    // the frozen journals: over the copy of the ledger that the dry run settled, or not at all.
    let stub_refuses = match &preview.settled {
        Some(ledger) => stubs_preview(roots, staged, ledger, *retry, report)?,
        None => preview.stubs_unjudged(roots, staged, *retry, report)?,
    };
    for line in &preview.lines {
        reported(report, line)?;
    }
    // The run with `--yes` reaches the check of the frozen journals only where nothing above
    // refuses it: no entry stops the sweep or the deletes before the mark, the ledger here is
    // taken, the dry run of the witness settled its copy of the ledger, no stub zone refuses,
    // and no frozen journal is past the reach of a thaw.
    let above = blocked_restore(blockers).is_some()
        || query_log.is_none()
        || named.ledger_here.is_err()
        || !named.times_blockers.is_empty()
        || named.times_unread.is_some()
        || !named.side_blockers.is_empty()
        || !named.pending_blockers.is_empty()
        || stub_refuses;
    let judged = match &preview.ledger {
        _ if above || !preview.refused.is_empty() => Judged::StoppedAbove,
        restore_witness::DryLedger::Settled(ledger) => Judged::Over(ledger),
        restore_witness::DryLedger::Refused => Judged::StoppedAbove,
        restore_witness::DryLedger::Unwritten => Judged::Unwritten,
    };
    frozen_preview(roots, judged, &preview.refused, staged, report)?;
    // Replaced, rather than written. The roots and the lock file are there by now,
    // which review was right to call a write. Nothing of the installation was
    // touched, and that is what an operator is reading this line for.
    reported(
        report,
        "nothing was replaced. Run it again with --yes to do it",
    )?;
    Ok(())
}

/// The lock of the prune of a journal, taken after a backup that still copies lets it go: none
/// where the server never made its file.
fn prune_held(roots: &Roots) -> Result<Option<state::prune_lock::PruneLock>, String> {
    // The lock of the prune of a journal, exclusive, after the lock of the state root and before
    // anything is replaced, until the mark goes. A backup beside the server that still copies holds
    // it shared, and a restore under it would replace the ledger, the generations and the journals
    // while the backup reads them. So the restore waits for it, and says so. A file that the server
    // never made is held by no backup.
    let prune_lock = roots.state.path.join(state::prune_lock::FILE);
    state::prune_lock::PruneLock::take_waiting(&roots.state.path, || {
        eprintln!(
            "tadoru restore: a backup of this state root still copies it, and holds {}. The \
             restore waits for the backup to finish",
            prune_lock.display()
        );
    })
    .map_err(|error| error.to_string())
}

/// The ledger here, which a restore of an archive with no ledger keeps: it opens, and the era of
/// its record changes can move.
fn kept_ledger_checked(roots: &Roots) -> Result<(), String> {
    // An archive with no ledger replaces none and deletes none, so the ledger of this state root
    // stays with its stored answers of record changes, and the restore has to close those. The same
    // rule as for the ledger of an archive, before the mark, so a ledger that cannot be closed
    // refuses the restore while nothing is replaced. Review found those answers left open. Here,
    // not in the preview, which opens no database of the installation.
    let control = state::ControlStore::open(&roots.state.path).map_err(|error| {
        format!(
            "this archive carries no {}, so the restore keeps the one here, and that one \
             cannot be opened: {error}. Nothing was replaced",
            state::control::FILE
        )
    })?;
    control.check_record_change_era().map_err(|error| {
        format!(
            "{error}, in the {file} of this state root, which a restore of this archive \
             keeps, because the archive carries none. Nothing was replaced. Restore an \
             archive that carries {file}",
            file = state::control::FILE
        )
    })?;
    Ok(())
}

/// The stub zones, the preflight of the serial witness and the frozen journals, before the mark.
/// It gives back what the witness here is, and the decision of the restore for it.
fn preflighted(
    roots: &Roots,
    claimed: &Claimed,
    staged: &state::backup::Staged,
    copy: Option<&state::SerialWitness>,
    (at, retry, early): (i64, bool, Option<&state::state_file::Emptying>),
    report: &mut dyn std::io::Write,
) -> Result<(config::WitnessHereKind, state::state_file::RestoreWitness), String> {
    // The preflight of the serial witness, before the mark, and the check of the frozen journals
    // against the rows after the restore. Then the frozen journals of
    // the running configuration, whose warnings say that the restore goes on, so they come once
    // nothing of the witness refuses it.
    // The stub zones that hold the journal of a primary first: the refusals of the
    // witness below name journal commands, which take no stub. Before them, each place of a
    // journal must read: each check below reads it, and a way out below names a command that
    // reads it by its path.
    places_readable(roots)?;
    stubs_at_restore(roots, staged, retry, report)?;
    // A publication of a new state file that a stop cut short is finished first, as each start
    // finishes it, so the preflight reads the witness of the file that the next start opens. The
    // finish decides nothing: its marker named the new file before the stop.
    let finished = state::state_file::restore_finish(&claimed.pinned, &claimed.accounts)
        .map_err(|error| format!("{}. Nothing was replaced", unread_refusal(&error)))?;
    finished_reported(finished);
    let preflight = restore_witness::preflight(roots, staged, copy, at)?;
    let witness = preflight.decision(at);
    // The check of the empty again, with the decision of the preflight, on the file that the
    // finish left: a salvage that the decision plans and that would stop under the mark refuses
    // here. Only this check removes the folders of a check that a stop left.
    let planned =
        state::state_file::restore_can_empty(&claimed.pinned, staged.accounts().is_some(), witness)
            .map_err(|error| unread_refusal(&error))?;
    // The lines above said the act on the state file that the read of the witness for the preview
    // planned. Where the decision of the preflight plans another, the run says the act it does. The
    // words of a problem play no part: the preview read the file before the finish of a
    // publication, and the same damage can read in other words.
    if let Some(early) = early
        && !early.same_act(&planned.emptying)
    {
        let now = state::state_file::Planned {
            finishing: None,
            emptying: planned.emptying,
        };
        for line in times_lines(Some(&now)) {
            println!("after the preflight of the serial witness, {line}");
        }
    }
    frozen_at_restore(roots, staged, report)?;
    restore_step("after the preflight")?;
    Ok((preflight.here, witness))
}

/// The mark of an unfinished restore, and the lines of the query log that a run with `--yes` says
/// after it.
fn marked(
    pinned: &state::backup::PinnedRoot,
    archive: &Path,
    staged: &state::backup::Staged,
    query_log_lines: &[String],
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    // Before anything is replaced. A restore is several durability domains and
    // cannot be one atomic step, so a failure halfway leaves configuration from the
    // archive beside credentials from the installation that was here. That mixture
    // starts and looks like a working server. The mark is what stops it, and it goes
    // when the revision is recorded. Found by review.
    state::backup::mark_unfinished(pinned, archive, &staged.manifest, &staged.sealed)
        .map_err(|error| error.to_string())?;
    for line in query_log_lines {
        writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))?;
    }
    restore_step("after the mark")?;
    Ok(())
}

/// The deletes under the mark, the accounts of the archive, the place of the query log, and the
/// files of the archive put in place.
fn files_placed(
    pinned: &state::backup::PinnedRoot,
    (accounts, backups): (
        &state::auth_lock::AuthLock,
        Option<&state::prune_lock::PruneLock>,
    ),
    staged: &state::backup::Staged,
    query_log: Option<&state::backup::QueryLogPlan>,
    witness: state::state_file::RestoreWitness,
) -> Result<(), String> {
    // The times of records first, under the mark and before any file is replaced. They are this
    // node's, and no archive carries them, so a row of the installation that was here would stand
    // beside the records of the archive as a time that no change gave. At each run, so a run after
    // a crash empties what the run before left.
    // The accounts of the archive in the same act, where it carries them and this run opened
    // them: a new state file holds them, with no time and no session, because a session is one
    // node's, and the file here goes aside unread. An archive whose accounts this run did not open
    // leaves those here.
    let emptied = state::state_file::restore_parts(
        pinned,
        accounts,
        backups,
        staged.accounts().as_deref(),
        witness,
    )
    .map_err(|error| format!("putting the accounts and the times of records in place: {error}"))?;
    finished_reported(emptied.finished);
    let witness_marked = matches!(
        emptied.witness,
        state::state_file::WitnessRestored::Marked { .. }
    );
    match emptied.times {
        state::state_file::TimesEmptied::NoFile | state::state_file::TimesEmptied::Points(_) => {}
        // The new file holds the serial witness again, with the mark of a lost history.
        state::state_file::TimesEmptied::Salvaged { moved, problem } if witness_marked => println!(
            "a new state file took the place of the one here ({problem}), with no time of \
             records in it and the serial witness with the mark of a lost history, and the old \
             one went aside: {}",
            names_of(&moved)
        ),
        state::state_file::TimesEmptied::Salvaged { moved, problem } => println!(
            "the times of records in the state file did not read ({problem}), so a new state \
             file took its place with no time in it, and the old one went aside: {}",
            names_of(&moved)
        ),
        state::state_file::TimesEmptied::Replaced { moved } => {
            // The part of the file here is copied into the new file where it stays, so that file
            // went aside read. Else no page of it was read.
            let (witness, read) = match &emptied.witness {
                state::state_file::WitnessRestored::Kept => {
                    (", the serial witness of the node", "")
                }
                // A copy of the part that did not read: the file was read, and the part came back
                // with the mark.
                state::state_file::WitnessRestored::Marked {
                    problem: Some(_), ..
                } => (", the serial witness with the mark of a lost history", ""),
                state::state_file::WitnessRestored::Marked { problem: None, .. } => (
                    ", the serial witness with the mark of a lost history",
                    " unread",
                ),
                state::state_file::WitnessRestored::Unmade => ("", " unread"),
            };
            println!(
                "a new state file with the accounts of the archive{witness} and no time in it \
                 took the place of the one here, which went aside{read} to {}",
                names_of(&moved)
            );
            // The file that went aside stays, so a restore that went wrong has its way back, and
            // the person deletes it.
            let (holds, it) = match moved.len() {
                1 => ("holds", "it"),
                _ => ("hold", "them"),
            };
            println!(
                "{} still {holds} the accounts, the password hashes and the sessions that this \
                 restore replaced: delete {it} once the restore checks out",
                names_of(&moved)
            );
        }
    }
    match emptied.accounts {
        state::state_file::AccountsRestored::Kept => {}
        state::state_file::AccountsRestored::Put | state::state_file::AccountsRestored::Made => {
            println!(
                "the accounts of the archive took the place of those here, and its sessions \
                 ended, because a session is one node's"
            );
        }
    }
    restore_step("after the accounts")?;
    // The record of the lists that a pass of the watcher owes is of the config root that this
    // replaces, so it goes too, under the mark and at each run.
    restore_step("before the owed lists")?;
    state::backup::remove_pending_lists(pinned).map_err(|error| error.to_string())?;
    // The copy of each secondary zone, its check and what a start set aside: an archive holds none,
    // and a copy of this node judged against the rows that the restore brings would serve a serial
    // that its row never saw. Through the pinned state root, under the mark and at each run, so a
    // run after a crash deletes what the run before left, and the next start finds no copy.
    restore_step("before the copies")?;
    let copies = zone_store::secondary_copies::remove_for_restore(
        pinned.descriptor(),
        pinned.path(),
    )
    .map_err(|error| {
        format!(
            "the files are not restored yet, and the copies of the secondary zones were not \
                 all deleted: {error}. Run the same archive again"
        )
    })?;
    if !copies.is_empty() {
        println!(
            "deleted {} files of the copies of secondary zones",
            copies.len()
        );
    }
    // `telemetry.place` for the state root before the files, where the plan moves the place or the
    // file is missing: a run of the same archive after a crash then reads the state root as the
    // place that ran, and finds no move and no old copy to refuse.
    if let Some(plan) = query_log {
        state::backup::write_query_log_place(plan, pinned).map_err(|error| {
            format!("the files are not restored yet, and {error}. Run the same archive again")
        })?;
    }
    restore_step("before the files")?;

    let written = state::backup::put_in_place(staged, pinned).map_err(|error| error.to_string())?;
    println!("restored {} files", written.len());
    Ok(())
}

/// The era of the record changes of the ledger moved once, where the restore puts a ledger in place
/// or keeps the one here.
fn era_moved(
    roots: &Roots,
    staged: &state::backup::Staged,
    keeps_ledger: bool,
) -> Result<(), String> {
    // Right after the files are in place, before any other database of the installation opens and
    // before the mark clears: the archive's ledger is in place with the era that it had, and a move
    // up by one closes every stored answer of the archive. The check in `usable` held the same file
    // to the same rule, and a run of the same archive puts it back and moves it once. Where the
    // archive carries no ledger, the one here stays, which the check above held to the rule, and
    // the move closes its answers. Each run of such an archive moves that era once more, which
    // closes nothing less.
    if carries_ledger(&staged.manifest) || keeps_ledger {
        let control = state::ControlStore::open(&roots.state.path).map_err(|error| {
            format!(
                "the files are restored and the ledger could not be opened: {error}. Run the \
                 same archive again"
            )
        })?;
        control.advance_record_change_era().map_err(|error| match keeps_ledger {
            false => format!(
                "the files are restored and the stored answers of the archive are not closed \
                 yet: {error}. Run the same archive again"
            ),
            // The ledger here stays, so a run of the same archive moves its era once more.
            true => format!(
                "the files are restored and the stored answers of the {} of this state root are \
                 not closed yet: {error}",
                state::control::FILE
            ),
        })?;
    }
    restore_step("after the era")?;
    Ok(())
}

/// The copy of the serial witness merged into the witness of this node, with its lines.
fn witness_merged(
    roots: &Roots,
    copy: Option<&state::SerialWitness>,
    here: config::WitnessHereKind,
    at: i64,
    report: &mut dyn std::io::Write,
) -> Result<config::WitnessRestored, String> {
    // The merge of the copy into the witness of this node, after its files, which settles the
    // restored ledger and writes the mark that the witness exists where a store stands.
    let (restored_witness, merged) = restore_witness::merge(roots, copy, here, at)?;
    for line in merged {
        writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))?;
    }
    restore_step("after the merge")?;
    Ok(restored_witness)
}

/// The manager of the restored configuration, with the serial witness open where a store stands.
fn manager_opened(
    roots: &Roots,
    restored_witness: &config::WitnessRestored,
    at: i64,
) -> Result<ConfigManager, String> {
    // Over the roots that the restore made before its claim, with no look for the state file: a
    // restore into a state root that no start made is the one stopped command that makes it a
    // root, and the next start makes the state file.
    let manager = open_made(roots)?;
    restore_step("after the manager")?;

    // The process of the restore holds the witness while it records its revision, so the gate of
    // that revision moves each restored serial in its text and stops each zone that a fence or a
    // lost history stops. Only where a store stands after the merge: where the node has no witness
    // and the archive no copy, the next start is a first start.
    if config::restore_holds_witness(restored_witness, &roots.state.path) {
        manager.witness().open_restored(at).map_err(|error| {
            format!(
                "the files are restored and the serial witness could not be opened: {error}. Run \
                 the same archive again"
            )
        })?;
    }
    restore_step("after the witness")?;
    Ok(manager)
}

/// The restore recorded as a revision, with the lines of the files that the walk skips. It gives
/// back the revision.
fn revision_recorded(
    manager: &ConfigManager,
    roots: &Roots,
    staged: &state::backup::Staged,
    report: &mut dyn std::io::Write,
) -> Result<u64, String> {
    // A file of the restored revision under a name that the walk skips, read before the adoption,
    // which reads the restored revision by the walk and so leaves the file out of the revision it
    // records. Said once the adoption has named that revision.
    let skipped = skipped_names(manager);

    // The restore itself becomes a revision, so it is in the history rather than an
    // event outside it. The command log came from the archive, so this is the first
    // entry after whatever the archive held.
    //
    // This is also what writes the config root. An adoption takes the generation the
    // pointer names, which this restore just put back, and publishing a revision
    // projects it into the config root over whatever is there. So the checkout comes
    // from the archive's authoritative generation rather than from a copy of somebody
    // else's checkout, which is the mixing review found: an archive that carried both
    // could restore a hand edit nobody had adopted and then adopt it. Found by review.
    let now = state::backup::now();
    let id = format!("restore:{}", state::backup::stamp(now));
    let command = config::Command {
        id: config::CommandId::new(&id)
            .ok_or_else(|| String::from("could not name the command that records the restore"))?,
        origin: config::ChangeOrigin::Filesystem,
        revision: None,
        payload: Payload::Adopt,
    };
    let revision = match manager.submit(command, now.value()) {
        Ok(applied) => {
            println!(
                "the restored configuration is revision {}, recorded as {id}",
                applied.revision
            );
            applied.revision
        }
        // The archive holds the configuration that is already running, so there is
        // nothing to record and no revision to spend. A restore onto the machine the
        // archive came from is the ordinary way to meet this.
        Err(config::CommandError::AlreadyApplied(applied)) => {
            println!(
                "the restored configuration is what revision {} already holds",
                applied.revision
            );
            applied.revision
        }
        // A thaw of the restored revision that no journal here holds: no start runs while the
        // mark stands, so the way out of the write path, a start, is not one here. The check
        // before the mark keeps a run of this build from it. A build before it could
        // reach it, and a run of the same archive meets it again.
        Err(error) => {
            if let Ok(Some((zone, _))) = manager.zones().waiting_thaw() {
                return Err(format!(
                    "the files are restored and the revision could not be recorded: {}",
                    restore_witness::thaw_refusal(
                        &zone,
                        staged.manifest.revision.value(),
                        false,
                        true,
                        &roots.state.path,
                    )
                ));
            }
            return Err(format!(
                "the files are restored and the revision could not be recorded: {error}. \
                 Roll back to a revision that verifies, or run an older archive"
            ));
        }
    };

    for line in skipped_names_at_restore(skipped.as_ref(), revision) {
        writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))?;
    }

    restore_step("after the adoption")?;
    Ok(revision)
}

/// The DNS-01 challenges and the held adds of the ledger reconciled with the restored revision,
/// with their report and the line of a setting that is off. It gives back the ledger, which the
/// restore holds open until its mark goes.
fn reconciled(
    manager: &ConfigManager,
    roots: &Roots,
    revision: u64,
    report: &mut dyn std::io::Write,
) -> Result<state::ControlStore, String> {
    // The lines of the DNS-01 challenges and the held adds of the ledger, held to each other.
    // Before the mark goes, so a restore that stops here runs this again.
    let snapshot = manager.snapshot_of(revision).map_err(|error| {
        format!("the files are restored and the configuration cannot be read back: {error}")
    })?;
    let control = state::ControlStore::open(&roots.state.path).map_err(|error| {
        format!("the files are restored and the ledger cannot be opened: {error}")
    })?;
    let reconciled = crate::challenges::reconcile(&roots.state.path, &control, &snapshot)
        .map_err(|error| format!("the files are restored, and {error}"))?;
    crate::challenges::report(&reconciled, report)
        .map_err(|error| format!("the files are restored, and the report failed: {error}"))?;
    if let Some(line) = setting_off_line(&snapshot.blocking) {
        writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))?;
    }
    restore_step("after the reconcile")?;
    Ok(control)
}

/// The gate and the lock of the accounts, exclusive, for a restore or a rewrite, the `command`,
/// as `take` takes them: it waits for an account command that holds the lock, and says so once on
/// standard error. A restore takes them by the path of the state root. A rewrite takes them under
/// the descriptor of the root that it opened (`state::rewrite::Root::take_accounts_waiting`).
pub(super) fn accounts_lock(
    roots: &Roots,
    command: &str,
    take: impl FnOnce(&mut dyn FnMut()) -> Result<state::auth_lock::AuthLock, state::StoreError>,
) -> Result<state::auth_lock::AuthLock, String> {
    let lock = roots.state.path.join(state::auth_lock::FILE);
    take(&mut || {
        #[cfg(test)]
        RESTORE_WAITS.with(|told| {
            if let Some(told) = told.borrow_mut().take() {
                let _ = told.send(());
            }
        });
        eprintln!(
            "tadoru {command}: an account command is using {}, and holds {}. The {command} waits \
             for it to finish",
            roots.state.path.join(state::auth::FILE).display(),
            lock.display()
        );
    })
    .map_err(|error| error.to_string())
}

#[cfg(test)]
type Step = (&'static str, Box<dyn FnMut()>);

/// What a test runs on the staged state root of a restore.
#[cfg(test)]
type StagedHook = Box<dyn FnOnce(&Path)>;

thread_local! {
    /// The step of a restore at which a test stops it, as a crash would there.
    #[cfg(test)]
    pub(super) static RESTORE_STOPS_AT: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
    /// The step of a restore at which a test runs something on the thread of the restore, such as
    /// an account command.
    #[cfg(test)]
    pub(super) static RESTORE_RUNS_AT: std::cell::RefCell<Option<Step>> =
        const { std::cell::RefCell::new(None) };
    /// Run once by a test on the staged state root of a restore, right before the checks of the
    /// staged files.
    #[cfg(test)]
    pub(super) static STAGED_HOOK: std::cell::RefCell<Option<StagedHook>> =
        const { std::cell::RefCell::new(None) };
    /// Told once, where a test set it, when a restore finds the lock of the accounts held and is
    /// about to wait for it.
    #[cfg(test)]
    pub(super) static RESTORE_WAITS: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> =
        const { std::cell::RefCell::new(None) };
}

/// A step of a restore, where a test can stop it to hold what a rerun of the same archive does
/// there, or run something on its thread. Outside tests it does nothing.
fn restore_step(step: &'static str) -> Result<(), String> {
    #[cfg(test)]
    RESTORE_RUNS_AT.with(|runs| {
        if let Some((at, run)) = runs.borrow_mut().as_mut()
            && *at == step
        {
            run();
        }
    });
    #[cfg(test)]
    if RESTORE_STOPS_AT.with(std::cell::Cell::get) == Some(step) {
        return Err(format!("a test stopped the restore {step}"));
    }
    let _ = step;
    Ok(())
}

/// The lines that say what a restore is about to do to `paths`, each named by `kind`, singular
/// and plural: none where `paths` is empty.
fn listing(what: &str, paths: &[PathBuf], (one, many): (&str, &str)) -> Vec<String> {
    if paths.is_empty() {
        return Vec::new();
    }
    let kind = match paths.len() {
        1 => one,
        _ => many,
    };
    let mut lines = vec![format!("{what} {} {kind}, including:", paths.len())];
    lines.extend(
        paths
            .iter()
            .take(REPLACING_SHOWN)
            .map(|path| format!("  {}", path.display())),
    );
    if paths.len() > REPLACING_SHOWN {
        lines.push(format!("  and {} more", paths.len() - REPLACING_SHOWN));
    }
    lines
}

/// The lines of the files and the directories that a restore deletes, read from both lists
/// together, so the preview never says that nothing is deleted where a directory goes. Review
/// found "nothing here will be deleted" above the directories that it removed.
fn deletions(files: &[PathBuf], directories: &[PathBuf]) -> Vec<String> {
    if files.is_empty() && directories.is_empty() {
        return vec![String::from("nothing here will be deleted")];
    }
    let mut lines = listing("this deletes", files, ("file", "files"));
    let what = match files.is_empty() {
        true => "this removes",
        false => "and it removes",
    };
    lines.extend(listing(what, directories, ("directory", "directories")));
    lines
}

/// The lines of what a restore deletes in `state_root`: the record of the owed lists first, then
/// the files of the copies of the secondary zones, then the files that the sweep removes, then its
/// directories, then the state file whose times of records it empties. The preview takes its lines from here, so a test reads what it says.
pub(super) fn deletion_lines(
    staged: &state::backup::Staged,
    state_root: &Path,
    times: Option<&state::state_file::Planned>,
) -> Result<Vec<String>, String> {
    let mut removing = state::backup::would_remove_pending_lists(state_root);
    // The files of the copies of the secondary zones, which the restore deletes after the record
    // of the owed lists. A `zones` that does not read refuses the restore here, before its mark.
    removing.extend(
        zone_store::secondary_copies::restore_deletes(state_root).map_err(|error| {
            format!(
                "the copies of the secondary zones that a restore deletes cannot be read: {error}"
            )
        })?,
    );
    removing.extend(
        state::backup::would_remove(staged, state_root)
            .map_err(|error| format!("what a restore would delete cannot be read: {error}"))?,
    );
    // And the directories that the sweep removes once their files are gone, such as those of the
    // generations past the archive's revision, so the preview and the sweep stay one plan.
    let emptied = state::backup::would_remove_directories(staged, state_root)
        .map_err(|error| format!("what a restore would delete cannot be read: {error}"))?;
    let mut lines = deletions(&removing, &emptied);
    lines.extend(times_lines(times));
    Ok(lines)
}

/// The lines of what a restore does with the state file by the plan `times`: the finish of a
/// publication that a stop cut short, then the empty of the times of records or the new file that
/// takes its place.
fn times_lines(times: Option<&state::state_file::Planned>) -> Vec<String> {
    let mut lines = Vec::new();
    // The times of records, which no archive carries. A restore that finds no state file makes one
    // only for the accounts of the archive or for a witness with the mark of a lost history, with
    // no time in it. Else the next start makes it.
    if let Some(finishing) = times.and_then(|times| times.finishing.as_ref()) {
        lines.push(match finishing.moved.as_slice() {
            [] => format!(
                "it first finishes the publication of {} that a stop cut short, which puts it at \
                 the name of the state file",
                finishing.new.display()
            ),
            moved => format!(
                "it first finishes the publication of {} that a stop cut short: it moves {} aside \
                 to {}, and puts the new file in its place",
                finishing.new.display(),
                names_of(moved),
                finishing.aside.display()
            ),
        });
    }
    match times.map(|times| &times.emptying) {
        None | Some(state::state_file::Emptying::NoFile) => {}
        Some(state::state_file::Emptying::InPlace { file }) => lines.push(format!(
            "it empties the times of records in {}",
            file.display()
        )),
        Some(state::state_file::Emptying::Salvage {
            file,
            problem,
            of_witness: true,
        }) => lines.push(format!(
            "the serial witness in {} comes back with the mark of a lost history ({problem}), so a \
             new state file with that witness and no time of records in it takes its place, and \
             the old one goes aside",
            file.display()
        )),
        Some(state::state_file::Emptying::Salvage {
            file,
            problem,
            of_witness: false,
        }) => lines.push(format!(
            "the times of records in {} do not read ({problem}), so a new state file with no time \
             in it takes its place, and the old one goes aside",
            file.display()
        )),
        Some(state::state_file::Emptying::Replaced { file, witness }) => {
            lines.push(replaced_line(file, *witness));
        }
    }
    lines
}

/// The line of the plan where the accounts of the archive go into a new state file in place of
/// `file`, by the decision `witness` for the serial witness: the part of `file` is copied into the
/// new file where it stays, and else no page of `file` is read.
fn replaced_line(file: &Path, witness: state::state_file::RestoreWitness) -> String {
    match witness {
        state::state_file::RestoreWitness::Kept => format!(
            "a new state file with the accounts of the archive, the serial witness of {} and no \
             time in it takes its place, and the old one goes aside",
            file.display()
        ),
        state::state_file::RestoreWitness::Lost { .. } => format!(
            "a new state file with the accounts of the archive, the serial witness with the mark \
             of a lost history and no time in it takes the place of {}, and the old one goes \
             aside unread",
            file.display()
        ),
        state::state_file::RestoreWitness::Unmade => format!(
            "a new state file with the accounts of the archive and no time in it takes the place \
             of {}, and the old one goes aside unread",
            file.display()
        ),
    }
}

/// The lines of the preview that name the entries that stand as no file at a name that the restore
/// deletes: none where `blockers` is empty.
fn entry_blocker_lines(blockers: &[PathBuf]) -> Vec<String> {
    listing(
        "this cannot delete",
        blockers,
        ("entry that is no file", "entries that are no file"),
    )
}

/// The refusal of a restore where `blockers` stand at names of the state file, naming the first,
/// or `None` where nothing does.
fn times_refusal(blockers: &[PathBuf]) -> Option<String> {
    let first = blockers.first()?;
    Some(format!(
        "the restore cannot empty the times of records in the state file, because {} is no \
         regular file. A restore opens the state file and its side files with no link followed, \
         and moves nothing at their names. Move it away by hand, then run the same archive again",
        first.display()
    ))
}

/// The refusal of a restore whose empty of the times of records would refuse, for the reason of
/// `error`, with the advice of its kind.
fn unread_refusal(error: &state::state_file::StateFileError) -> String {
    use state::StoreError;
    use state::state_file::StateFileError;
    let advice = match error {
        // Its words hold their own advice.
        StateFileError::RestoreBegun { .. } => {
            return format!("the restore cannot empty the times of records, because {error}");
        }
        StateFileError::Publish(_) => {
            "A restore finishes no publication of a new state file that would not finish. Look at \
             the files that it names with every process stopped, then run the same archive again"
        }
        StateFileError::Store(StoreError::NotTheStateFile { .. })
        | StateFileError::PartOfAnotherBuild { .. } => {
            "A restore replaces nothing at the name of the state file that it cannot read as the \
             state file of this build. Move the file away by hand, then run the same archive again"
        }
        // Only the accounts are such a part. A restore that keeps them copies them into a new
        // state file, and these do not copy, so the run would stop under its mark at each run.
        StateFileError::PartDamaged { .. } => {
            "A restore that keeps the accounts here copies them into a new state file, and these \
             do not copy. Give the passphrase of the archive, so that its accounts take their \
             place, then run the same archive again"
        }
        _ => "Fix the cause, then run the same archive again",
    };
    format!("the restore cannot empty the times of records, because {error}. {advice}")
}

/// `paths`, each as it displays, in one line.
/// The line of a publication of a new state file that a stop cut short, which the restore
/// finished.
fn finished_reported(finished: Option<state::publish::Finished>) {
    match finished {
        None => {}
        Some(state::publish::Finished::Published(published)) => println!(
            "a publication of a new state file that a stop cut short is finished: {} went aside \
             to {}",
            names_of(&published.moved),
            published.aside.display()
        ),
        Some(state::publish::Finished::MarkerDeleted) => println!(
            "a publication of a new state file that a stop cut short is finished: its marker went"
        ),
    }
}

fn names_of(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The lines that a restore says of its plan of the query log: why it leaves the log of the archive
/// out, or what the next start reports of the store in memory that it leaves as an old copy, and an
/// older copy whose record it ends since the record keeps one old copy only.
fn query_log_lines(plan: Option<&state::backup::QueryLogPlan>) -> Vec<String> {
    use query_log::OldCopy;
    match plan {
        Some(state::backup::QueryLogPlan::LeftOut(why)) => {
            vec![format!(
                "{why}, and the query log of the archive is left out"
            )]
        }
        Some(state::backup::QueryLogPlan::StateRoot {
            old_copy, unkept, ..
        }) => {
            let mut lines: Vec<String> = Vec::new();
            match old_copy {
                Some(OldCopy::Left(left)) => lines.push(format!(
                    "the query log in memory at {} stays as an old copy, which the server reports \
                     and never deletes",
                    left.directory.display()
                )),
                Some(OldCopy::Unread {
                    directory: Some(directory),
                    problem,
                    ..
                }) => lines.push(format!(
                    "the query log in memory at {} can stay as an old copy, which the server \
                     reports and never deletes, but its place does not read: {problem}",
                    directory.display()
                )),
                Some(OldCopy::Unread {
                    directory: None,
                    place,
                    problem,
                }) => lines.push(format!(
                    "the query log in memory, {}, can stay as an old copy at its old path, which \
                     the server reports and never deletes, but the server cannot read it: \
                     {problem}",
                    place.id().directory_name()
                )),
                Some(OldCopy::Unknown { problem }) => lines.push(format!(
                    "where an old copy of the query log is cannot be known: {problem}"
                )),
                None => {}
            }
            if let Some(unkept) = unkept {
                lines.push(format!(
                    "the record of the query log keeps one old copy only, so this restore ends the \
                     record of {}, an older copy of the query log, which can still be at its old \
                     place, such as an old runtime root, and the server no longer reports it. \
                     Check for that directory by hand",
                    unkept.place.id().directory_name()
                ));
            }
            lines
        }
        Some(state::backup::QueryLogPlan::NotCarried) | None => Vec::new(),
    }
}

/// Where the restored configuration keeps the query log: `telemetry_storage` of the `node.toml` of
/// the active generation of the archive, read from the stage. `usable` read that generation before.
fn restored_storage(staged: &state::backup::Staged) -> Result<query_log::Storage, String> {
    let generations = config::Generations::new(&staged.directory.path().join("state"));
    let Some(revision) = generations.current().map_err(|error| error.to_string())? else {
        return Err(String::from(
            "this archive names no active configuration, so nothing was replaced",
        ));
    };
    config::Node::read(&generations.directory(revision).join(config::node::FILE))
        .map(|node| node.telemetry_storage())
        .map_err(|error| {
            format!("this archive holds a configuration this server cannot use: {error}")
        })
}

/// The refusal of a restore where `blockers` stand at the names of the side files of a database
/// that it puts in place, naming the first, or `None` where nothing does.
fn side_refusal(blockers: &[PathBuf]) -> Option<String> {
    let first = blockers.first()?;
    Some(format!(
        "the restore cannot delete {}, because it is no file. A restore deletes the -wal, the -shm \
         and the -journal of each database that it puts in place, and removes no directory at their \
         names. Remove it by hand, then run the same archive again",
        first.display()
    ))
}

/// The refusal of a restore where `blockers` stand at the names of the record of the lists that a
/// pass of the watcher owes, naming the first, or `None` where nothing does.
fn pending_refusal(blockers: &[PathBuf]) -> Option<String> {
    let first = blockers.first()?;
    Some(format!(
        "the restore cannot delete {}, because it is no file. A restore deletes the record of the \
         lists that a pass of the watcher owes, and removes no directory at its name. Set it \
         aside with `tadoru config recover-pending`, then run the same archive again",
        first.display()
    ))
}

/// The lines of the preview that name the entries that stop a restore: a heading, in the singular
/// or the plural, and the paths. None where nothing stops it. Through here, so a test reads what
/// the preview says.
fn blocker_lines(blockers: &[PathBuf]) -> Vec<String> {
    listing(
        "this cannot remove",
        blockers,
        (
            "entry that is neither a file nor a directory",
            "entries that are neither a file nor a directory",
        ),
    )
}

/// The refusal of a restore that `blockers` stop, naming the first, or `None` where nothing does.
fn blocked_restore(blockers: &[PathBuf]) -> Option<String> {
    let first = blockers.first()?;
    Some(format!(
        "the restore cannot remove the directories that hold {}, because a restore follows no \
         link and removes only files and directories. Remove it by hand, then run the same archive \
         again",
        first.display()
    ))
}

/// Whether the state root `state_root` holds a ledger, read with no link followed: `false` where
/// `control.sqlite` is not there, `true` where it is, and a refusal where it or one of its side
/// files (`-wal`, `-shm` and `-journal`) is anything but a regular file of one name. SQLite opens
/// a `-journal` with no `O_NONBLOCK` where it looks for a hot journal, so a FIFO there would block
/// that open. The check of the frozen zones opens that ledger, and a restore of an archive with no
/// ledger keeps it and moves its era, so a link, a file of another kind, or a second name would
/// take those opens and writes to a file that is not the state root's alone. Review found a link
/// to a file elsewhere opened, migrated and moved, the same open of the frozen zones for an archive
/// that carries a ledger, links at the side files, and hard links.
fn ledger_here(state_root: &Path) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt;

    let mut ledger = false;
    for side in std::iter::once("").chain(state::backup::SIDE_FILES) {
        let path = state_root.join(format!("{}{side}", state::control::FILE));
        let found = match std::fs::symlink_metadata(&path) {
            Ok(found) => found,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(format!(
                    "{} cannot be read: {error}. Nothing was replaced",
                    path.display()
                ));
            }
        };
        let kind = found.file_type();
        if kind.is_symlink() {
            return Err(format!(
                "{} is a link, and a restore follows no link in the state root. Nothing was \
                 replaced. Put the file itself there, or remove the link, and run the restore \
                 again",
                path.display()
            ));
        }
        if !kind.is_file() {
            return Err(format!(
                "{} is not a regular file, so it is no part of a ledger that a restore can keep \
                 or replace. Nothing was replaced. Move it away, and run the restore again",
                path.display()
            ));
        }
        if found.nlink() != 1 {
            return Err(format!(
                "{} has {} names, and a restore would change the file under each of them. \
                 Nothing was replaced. Give the state root a copy of its own, and run the restore \
                 again",
                path.display(),
                found.nlink()
            ));
        }
        ledger |= side.is_empty();
    }
    Ok(ledger)
}

/// Whether the manifest of an archive lists `control.sqlite`, so the restore puts it in place.
pub(super) fn carries_ledger(manifest: &state::backup::Manifest) -> bool {
    manifest
        .entries
        .iter()
        .any(|entry| entry.path == Path::new(state::control::FILE))
}

/// How many replaced files are listed before the count takes over.
const REPLACING_SHOWN: usize = 10;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/restore.rs"]
mod tests;
