//! `tadoru restore`: an archive staged and held to the state root here, its preview, and the run
//! with `--yes` that puts its files in place and records the revision of the restore.

use super::archive::passphrase_in;
use super::config_command::setting_off_line;
use super::restore_pkcs12::{Pkcs12Checked, Pkcs12Password};
use super::restore_query_log::{query_log_source, redactions_reported, tree_lines};
use super::restore_usable::usable;
use super::restore_watch::Watching;
use super::restore_zones::{
    Judged, frozen_at_restore, frozen_preview, places_readable, stubs_preview,
};
use super::{
    ConfigManager, Owner, Path, PathBuf, Payload, RESTORE_WAY_OUT, Roots, claim_or_make, open_made,
    print_lines, restore_witness, skipped_names, skipped_names_at_restore,
};
use state::backup::Unsupported;
use state::backup::inputs::{Inputs, StartRefused};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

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
        (
            refuse,
            state::backup::names::Leave::Refuse,
            Pkcs12Password::Keep,
        ),
        report,
    )
}

/// [`restore_reporting`], where `without_mac` says whether a passphrase takes an archive that
/// carries no MAC, `tadoru restore --without-mac`, `leave` whether the restore leaves out an
/// older revision whose names clash in case, `--leave-out-clashing-revisions`, and `pkcs12`
/// whether it replaces the only password that may open the PKCS #12 file,
/// `--replace-pkcs12-password`.
///
/// It runs its steps in order, each named for what it leaves done. A dry run stops at the dry run
/// of the serial witness, and a run with `--yes` goes on to the mark, the files and the revision.
// The tests call it. `tadoru restore` calls [`restore_with`], with its flag.
#[cfg(test)]
pub(super) fn restore_checking(
    roots: &Roots,
    archive: &Path,
    passphrase_file: Option<&Path>,
    yes: bool,
    version: &str,
    choices: (
        state::backup::WithoutMac,
        state::backup::names::Leave,
        Pkcs12Password,
    ),
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    restore_run(
        (roots, archive, passphrase_file),
        (yes, false),
        version,
        choices,
        report,
    )
}

/// [`restore_checking`], where `replace_unfinished`, `tadoru restore --replace-unfinished`, says that
/// the run replaces the unfinished restore of another archive with `archive`.
pub(super) fn restore_with(
    roots: &Roots,
    archive: &Path,
    passphrase_file: Option<&Path>,
    (yes, version): (bool, &str),
    choices: (
        state::backup::WithoutMac,
        state::backup::names::Leave,
        Pkcs12Password,
    ),
    replace_unfinished: bool,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    restore_run(
        (roots, archive, passphrase_file),
        (yes, replace_unfinished),
        version,
        choices,
        report,
    )
}

/// [`restore_reporting`] of a run that replaces the unfinished restore of another archive with
/// `archive`, as `tadoru restore --replace-unfinished` runs it.
#[cfg(all(test, debug_assertions, target_os = "linux"))]
pub(super) fn restore_taking_over(
    roots: &Roots,
    archive: &Path,
    passphrase_file: Option<&Path>,
    yes: bool,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let choices = (
        state::backup::WithoutMac::Refuse,
        state::backup::names::Leave::Refuse,
        Pkcs12Password::Keep,
    );
    restore_with(
        roots,
        archive,
        passphrase_file,
        (yes, "0.1.0"),
        choices,
        true,
        report,
    )
}

/// [`restore_checking`], where `takeover` says that the run replaces the unfinished restore of
/// another archive: it reads that mark before its claim, and again under it.
fn restore_run(
    (roots, archive, passphrase_file): (&Roots, &Path, Option<&Path>),
    (yes, takeover): (bool, bool),
    version: &str,
    choices: (
        state::backup::WithoutMac,
        state::backup::names::Leave,
        Pkcs12Password,
    ),
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let watching = Watching::of(takeover);
    restore_watched(
        (roots, archive, passphrase_file, &watching),
        (yes, takeover),
        version,
        choices,
        report,
    )
    .map_err(|error| watching.said(error))
}

/// The run of [`restore_run`] under `watching`, the watch of its state root.
fn restore_watched(
    (roots, archive, passphrase_file, watching): (&Roots, &Path, Option<&Path>, &Watching),
    (yes, takeover): (bool, bool),
    version: &str,
    choices: (
        state::backup::WithoutMac,
        state::backup::names::Leave,
        Pkcs12Password,
    ),
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let (without_mac, leave, pkcs12) = choices;
    let choices = (without_mac, leave);
    let mut previewed = Previewed::of(report);
    let report: &mut dyn std::io::Write = &mut previewed;
    // The archive and the passphrase file, opened once, before anything is read of the roots, and
    // held open to the return. Every read of them goes through these files.
    let mut inputs = Inputs::opened(archive, passphrase_file)
        .map_err(|error| format!("this restore is refused: {error} Nothing was changed."))?;
    let roots = &super::restore_watch::links_followed(roots)?;
    // The watch of the state root, before the first read and the first lock that the run rests on.
    // From here on the run uses the real path, so a link above the state root that changes leads
    // it nowhere else. A state root that is not there yet gets its watch once the run made it. A
    // link or a file at the path gets none, and the open below refuses it.
    let directory = std::fs::symlink_metadata(&roots.state.path).is_ok_and(|found| found.is_dir());
    let real;
    let roots = match directory {
        true => {
            let watched = watching.begin(&roots.state.path).map_err(|error| {
                format!("this restore is refused: {error}. Nothing was changed.")
            })?;
            real = rooted(roots, watched);
            &real
        }
        false => roots,
    };
    restore_step("after the watch")?;
    // A run that replaces the restore of another archive reads its mark before any write, and adds
    // the archive of that mark to the inputs that no root may hold.
    let over = match takeover {
        true => Some(super::restore_takeover::before_the_claim(
            roots,
            watching.watch(),
            &mut inputs,
        )?),
        false => None,
    };
    // Bound whole: the state root, the lock of the accounts and the claim are held to the return.
    let claimed = claimed(roots, &inputs, watching, report)?;
    let roots = &claimed.roots;
    let setup = setup_checked(&claimed.pinned, roots, "changed", None)?;
    // The mark of the second read, which the rest of a run that replaces a restore goes by.
    let read_again = match &over {
        Some(over) => Some(super::restore_takeover::under_the_claim(
            &claimed.pinned,
            over,
        )?),
        None => None,
    };
    // A temporary of the mark that a run left where it stopped before its rename holds a list of
    // the redactions and takes room that this run checks for, so it goes first, under the claim.
    if yes {
        state::backup::partial_removed(&claimed.pinned)
            .map_err(|error| format!("this restore is refused: {error}. {ROOTS_STAY}"))?;
    }
    // A staged password of a change of the PKCS #12 file here is a password that the next start
    // can put in place, so the check of the password below cannot judge what the next start
    // reads. Refused before the passphrase, the stage of the archive, a kept list or a wait for
    // the lock of the prune. The claim keeps every writer of a stage out to the return.
    stage_checked(&claimed.pinned)?;
    let mut staged = staged_archive(
        (archive, &claimed.pinned, yes, over.is_some()),
        &inputs,
        version,
        choices,
        report,
    )?;
    if let Some(over) = &over {
        super::restore_takeover::staged_as_read(&staged, over)?;
    }
    // An archive made by hand can carry one too. Its stage would land beside a ledger that can
    // lack its command, so it is refused before the mark.
    if let Some(entry) = staged
        .manifest
        .entries
        .iter()
        .find(|entry| front::secrets::is_stage_file(&entry.path))
    {
        return Err(format!(
            "this restore is refused: the archive holds {}, a staged password of a change of the \
             PKCS #12 file, and no backup writes one. {ROOTS_STAY}",
            entry.path.display()
        ));
    }
    let (run, line, mark) = mark_checked(&claimed.pinned, &staged, read_again)?;
    watching.runs_as(run);
    // The refusals of a run that replaces the restore of another archive, before anything of it
    // is replaced, with the marker of a publication that it read.
    let taken = match &over {
        Some(over) => Some((
            over.fingerprint().to_owned(),
            super::restore_takeover::checked(&claimed.pinned, &staged, over)?,
        )),
        None => None,
    };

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
    // Whether the restore replaces the only password that opens the PKCS #12 file of the restored
    // revision: a preview says it, and a run with `--yes` stops here before the wait for the prune.
    let pkcs12_checked = Pkcs12Checked {
        staged: &staged,
        pinned: &claimed.pinned,
        config_root: &roots.config.path,
        setup: &setup,
    };
    super::restore_pkcs12::checked_early(&pkcs12_checked, (yes, pkcs12), report)?;
    // The list of the redactions whose values the tree of the archive brings back, said and
    // flushed before any change of the run, and what the mark of this run holds of it. A run with
    // --yes that replaces the restore of another archive gives the refusals that the mark alone
    // makes now, and reads the list once it has finished the publication of that restore, since a
    // read in the middle of its moves would miss the records of the state file moved aside. A
    // preview of it over a marker says no list.
    if run == Run::Takeover {
        // Why the run places no tree, by the plan of the query log, for the rule of the query log.
        let why = match query_log.as_ref() {
            Some(state::backup::QueryLogPlan::LeftOut(why)) => why.clone(),
            Some(state::backup::QueryLogPlan::NotCarried) => {
                String::from("the archive carries no tree of the query log")
            }
            Some(state::backup::QueryLogPlan::StateRoot { .. }) => String::new(),
            None => String::from("the plan of the query log refuses, as the line above says"),
        };
        // With --yes the refusals that the mark alone makes come before the finish. A preview says
        // what --yes refuses and goes on. A preview that says the list says an older list that does
        // not read itself, and one over a marker says no list.
        let marker_stands = matches!(&taken, Some((_, Some(_))));
        if yes || !staged.places_tree() || marker_stands {
            let checked = super::restore_query_log::takeover_checked(
                &staged,
                &claimed.pinned,
                (mark.as_ref(), &why),
            );
            match (checked, yes) {
                (Ok(()), _) => {}
                (Err(refusal), true) => return Err(refusal),
                (Err(refusal), false) => reported(report, &refusal_with_yes(&refusal))?,
            }
        }
    }
    let keep = match (run, yes, &taken) {
        (Run::Takeover, true, _) => Listed::After(mark),
        (Run::Takeover, false, Some((_, Some(_)))) => {
            if staged.places_tree() {
                reported(
                    report,
                    "the list of the redactions of this node comes once the publication below is \
                     finished, so this preview says none",
                )?;
            }
            Listed::Now(super::restore_query_log::Keep::Legacy)
        }
        _ => Listed::Now(redactions_reported(
            &staged,
            (&claimed.pinned, mark),
            &roots.runtime.path,
            (yes, run),
            report,
        )?),
    };
    rest_of_run(
        (roots, archive, &claimed, watching),
        &staged,
        (query_log.as_ref(), &query_log_lines, keep),
        (yes, run, line, pkcs12),
        (taken, report),
    )
}

/// The list of the redactions of a run: said already, with what the mark holds of it, or to read
/// after the finish of a publication, from the mark that the run read.
enum Listed {
    Now(super::restore_query_log::Keep),
    After(Option<state::backup::Mark>),
}

/// The run past the list of the redactions: the marker of a publication, then the build with the
/// checks, the mark, the files and the steps after them, or the dry run.
fn rest_of_run(
    (roots, archive, claimed, watching): (&Roots, &Path, &Claimed, &Watching),
    staged: &state::backup::Staged,
    (query_log, query_log_lines, listed): (Option<&state::backup::QueryLogPlan>, &[String], Listed),
    (yes, run, line, pkcs12): (bool, Run, Option<state::NodeMark>, Pkcs12Password),
    (taken, report): (
        Option<(String, Option<state::publish::Marker>)>,
        &mut dyn std::io::Write,
    ),
) -> Result<(), String> {
    // The marker of a publication that stands: a preview reports it and stops, and a run finishes
    // it. A marker of this restore with the same selection proves every other file in place.
    let restored = state::publish::Restored {
        fingerprint: state::backup::fingerprint(&staged.manifest),
        selection: staged.selection(),
    };
    // The lock of the prune, exclusive, before the finish of a publication, as a start takes it:
    // the finish replaces the state file, which a backup beside the server can still be reading.
    // Taken in the state root that the restore pinned, and the root held to its path again after
    // the wait, since the finish goes by the path. Bound by name, so it is held to the return. A
    // preview takes no hold.
    let prune = match yes {
        true => {
            hooks::before_the_prune_lock();
            let prune = prune_held(&claimed.pinned)?;
            claimed
                .pinned
                .still_at_its_path()
                .map_err(|error| format!("{error}. Nothing was replaced"))?;
            // The setup again, after the wait, before the publication on every path that writes:
            // a mount made during the wait is seen, also on the way that finishes a publication of
            // the same selection and builds nothing.
            setup_checked(&claimed.pinned, roots, "replaced", Some(staged))?;
            prune
        }
        false => None,
    };
    let finished_first = match publication(
        (claimed, watching),
        &restored,
        (yes, run, taken.as_ref()),
        report,
    )? {
        Publication::Reported => return Ok(()),
        Publication::Published => {
            // The run that left the marker was past its mark, and this one says the line of the
            // old query log here, since it takes no mark of its own.
            if let Some(line) = super::restore_query_log::old_log_line(staged) {
                writeln!(report, "{line}")
                    .map_err(|error| format!("the report failed: {error}"))?;
            }
            let holds = matches!(
                state::SerialWitness::look(&roots.state.path),
                Ok(state::WitnessLook::Store { .. } | state::WitnessLook::Older { .. })
            );
            let at = state::backup::now().value();
            let lost = matches!(
                listed,
                Listed::Now(super::restore_query_log::Keep::LegacyLost)
            );
            return after_files(
                roots,
                (claimed, watching),
                staged,
                (holds, at, lost),
                report,
            );
        }
        Publication::Build { finished } => finished,
    };
    if run == Run::Again {
        aside_warned(&claimed.pinned, report)?;
    }
    // The list of a run that replaces a restore, now that the publication of that restore is
    // finished, before the build and the mark. A refusal says that the finish came first.
    let keep = match listed {
        Listed::Now(keep) => keep,
        Listed::After(mark) => {
            // A point where a test ends the process between the finish and the list.
            restore_step("after the finish")?;
            redactions_reported(
                staged,
                (&claimed.pinned, mark),
                &roots.runtime.path,
                (yes, run),
                report,
            )
            .map_err(|error| match finished_first {
                true => finished_first_said(&error),
                false => error,
            })?
        }
    };
    let keep = &keep;
    // A refusal after a run finished a publication that a stop cut short says that the finish
    // changed the state file first.
    let built = || -> Result<(), String> {
        // The copy of the serial witness, which the restore merges and puts in no place. It opens
        // once, from its manifest entry alone, and before anything else opens it.
        let copy = restore_witness::copy_of(staged)?;
        let at = state::backup::now().value();
        // A run first deletes the folders of a check that a crash left, which hold copies of the
        // accounts of the node. A dry run deletes none.
        if yes {
            state::state_file::restore_leftovers_removed(&claimed.pinned)
                .map_err(|error| format!("{error}. Nothing was replaced"))?;
        }
        // The ledgers are copied first, so the plan of the times reads their marks from the copies
        // and opens no ledger of the node.
        let dry = restore_witness::dry_copies(roots, staged, line)?;
        let witnessed = WitnessRead {
            staging: staged.directory.path(),
            marks: restore_witness::marks(&dry),
            copy: copy.is_some(),
            now: at,
        };
        let (times, here) =
            times_planned(&claimed.pinned, staged.accounts().is_some(), &witnessed)?;
        let blockers = sweep_listed(staged, roots, (&claimed.pinned, &times), yes, report)?;
        // The lines of the plan of the state file, which a dry run says only once its build
        // ends: a build that refuses gives its refusal in their place.
        let plan = times_lines(times.file_plan());
        let named = refusals_named(staged, &claimed.pinned, roots, (yes, times), report)?;
        // The archive carries no journal, so a zone frozen here stays frozen over the restore: the
        // projection would leave its files in the config root while the restored revision serves
        // others, and a zone that the archive lacks would come back frozen with no files to thaw. A
        // zone that a thaw can take refuses the restore before any file of the installation is
        // replaced. Every other frozen journal is named, and the restore goes on, because no thaw
        // takes it. A dry run names each frozen journal after its plan, judged as the run judges
        // it, over the scratch copy of the ledger that its dry run of the witness settled, so it
        // opens no database of the node.
        if !yes {
            let checked = DryRun {
                pinned: &claimed.pinned,
                blockers: &blockers,
                query_log,
                named: &named,
                run,
                plan: &plan,
            };
            let witness = (dry, here);
            return dry_run(roots, staged, copy.as_ref(), at, witness, &checked, report);
        }
        // The plan of the times read the witness for its preview alone. The preflight reads it
        // again, after the finish of a publication that waits, and decides.
        drop(here);
        let preflown = preflighted(
            roots,
            (claimed, watching),
            staged,
            copy.as_ref(),
            (at, line, run),
            report,
        )?;
        // The room of the state root for the files that the restore puts in place, checked after
        // the build of the new state file there, which stays until the publication, and after any
        // publication that the preflight finished.
        state::backup::room_before_mark(staged, &claimed.pinned)
            .map_err(|refusal| format!("this restore is refused: {refusal}"))?;
        // The setup and the PKCS #12 file once more, under the prune, right before the mark.
        let setup = setup_checked(&claimed.pinned, roots, "replaced", Some(staged))?;
        let pkcs12_checked = Pkcs12Checked {
            staged,
            pinned: &claimed.pinned,
            config_root: &roots.config.path,
            setup: &setup,
        };
        super::restore_pkcs12::checked_before_mark(&pkcs12_checked, pkcs12, report)?;
        marked(
            (&claimed.pinned, watching, run),
            (archive, preflown.mark),
            (staged, keep),
            query_log_lines,
            report,
        )?;
        files_placed(&claimed.pinned, prune.as_ref(), staged, query_log)?;
        published(claimed, restored, &preflown.built)?;
        let holds = config::restore_holds_witness(&preflown.restored, &roots.state.path);
        let lost = matches!(keep, super::restore_query_log::Keep::LegacyLost);
        after_files(
            roots,
            (claimed, watching),
            staged,
            (holds, at, lost),
            report,
        )
    };
    built().map_err(|error| match finished_first {
        true => finished_first_said(&error),
        false => error,
    })
}

/// `refusal` with its words that nothing changed, where a run finished the publication of a new
/// state file that a stop cut short first: they say that the finish came first.
fn finished_first_said(refusal: &str) -> String {
    for words in ["Nothing was changed", "Nothing was replaced"] {
        if let Some(at) = refusal.find(words) {
            let end = at + words.len();
            return format!(
                "{} (the publication of a new state file that a stop cut short was finished \
                 first){}",
                &refusal[..end],
                &refusal[end..]
            );
        }
    }
    refusal.to_owned()
}

/// The steps after the files: the manager with the witness, the revision of the restore, the
/// reconcile, and the clear of the mark. `holds` says that the state file holds a witness, which
/// the process of the restore opens at `at`.
///
/// Once the mark is gone for good the restore finished, so no failed write of a report changes its
/// exit status: a warning goes to the report, else to standard error, else nowhere. `lost` says that
/// the mark was of an older form with no list of the redactions beside it that reads, while its
/// archive carries the tree of the query log, so an earlier run may have placed that tree.
fn after_files(
    roots: &Roots,
    (claimed, watching): (&Claimed, &Watching),
    staged: &state::backup::Staged,
    (holds, at, lost): (bool, i64, bool),
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let manager = manager_opened(roots, holds, at)?;
    let revision = revision_recorded(&manager, roots, staged, report)?;
    // The ledger that the reconcile read stays open until the mark goes.
    let _ledger = reconciled(&manager, roots, revision, report)?;

    // The write of the pointer only warns where its directory does not sync, and the clear of the
    // mark is durable: a power cut could then leave the pointer of before and no mark. A run again
    // syncs it too, where its adoption wrote no pointer.
    manager.generations().sync_pointer().map_err(|error| {
        format!(
            "the files are restored and the pointer of the restored configuration is not durable \
             yet: {error}. {MARK_STAYS} Fix the disk, and run the same archive again"
        )
    })?;

    restore_step("after the sync of the pointer")?;

    // The steps since the files went by the path: the databases, the revision, the pointer and
    // the zones. So the last look comes after all of them, and only then does the mark go.
    watching
        .last()
        .map_err(|moved| format!("this restore does not finish: {moved}"))?;

    // Last, so everything before it is done. A failure here leaves a server that
    // refuses to start and an archive that finishes the job when it is run again,
    // which is the safe way round.
    let left = state::backup::mark_finished(&claimed.pinned).map_err(|error| {
        match state::backup::Mark::read(&claimed.pinned) {
            // The removal happened, and the sync after it did not.
            Ok(None) => format!(
                "the restore finished and removed its mark, and the removal is not durable yet: \
                 {error}. After a power loss the mark can be back, and the server then does not \
                 start. Fix the disk. Then start the server, which makes the removal durable, or \
                 first run the same archive again{}, which restores every file again",
                watching.without_the_flag()
            ),
            _ => format!("the restore finished and the mark it left could not be cleared: {error}"),
        }
    })?;
    if lost {
        warned(
            report,
            "warning: the restore finished. No saved list of the redactions of this node is \
             available, or the one beside the mark does not read. An earlier run of it may have \
             placed the files of the query log, and if it did, values of redactions that this \
             node made can have come back. Run the redactions that you know of again",
        );
    }
    if let Some(left) = left {
        warned(
            report,
            &format!("warning: the restore finished, and {left}"),
        );
    }
    Ok(())
}

/// Say `line` in `report`, or on standard error where the report fails, and nothing more where that
/// fails too: the restore finished, and its words change no exit status.
fn warned(report: &mut dyn std::io::Write, line: &str) {
    if writeln!(report, "{line}")
        .and_then(|()| report.flush())
        .is_err()
    {
        let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("{line}\n"));
    }
}

/// What a run does by the marker of a publication.
enum Publication {
    /// A preview reported the marker, and stops.
    Reported,
    /// A run again finished the publication of its restore with the same selection: every other
    /// file is in place, and it goes on at the steps after the files.
    Published,
    /// No marker of this restore stands now: the run builds. `finished` says that the run first
    /// finished a publication of a new state file that a stop cut short, which moved files.
    Build { finished: bool },
}

/// The marker of a publication that stands, by the rule of a restore: a preview reports it and
/// changes nothing. A run with `--yes` finishes it, and a marker of another archive refuses. With
/// no marker, it deletes a marker that was never placed.
fn publication(
    (claimed, watching): (&Claimed, &Watching),
    restored: &state::publish::Restored,
    (yes, run, taken): (bool, Run, Option<&(String, Option<state::publish::Marker>)>),
    report: &mut dyn std::io::Write,
) -> Result<Publication, String> {
    use super::restore_takeover::no_mark_refusal;
    use state::publish::PublishError;
    let refused = |error: &PublishError, other: &dyn Fn(&PublishError) -> String| match error {
        PublishError::NoMark { .. } => {
            watching.has_no_run_here();
            no_mark_refusal(error)
        }
        _ => other(error),
    };
    let root = claimed.pinned.path();
    // A preview of a run that replaces a restore names the marker that it read under its claim,
    // and that this run with --yes finishes it first: no start runs under the mark, and the restore
    // that the run replaces is the one that cannot finish.
    if let (false, Some((over, Some(marker)))) = (yes, taken) {
        let whose = match marker.kind() {
            state::publish::Kind::Restore(_) => {
                format!("the restore of the archive {over}, which this run replaces")
            }
            state::publish::Kind::Made => String::from("a start"),
            state::publish::Kind::Salvage => String::from("a salvage"),
        };
        reported(
            report,
            &format!(
                "{}: the publication of a new state file of {whose} is between its steps",
                root.join(state::publish::MARKER).display()
            ),
        )?;
        preview_ended(&claimed.pinned, END_OF_A_TAKEOVER_OVER_A_MARKER, report)?;
        return Ok(Publication::Reported);
    }
    if !yes {
        match state::publish::restore_marker_seen(root, restored) {
            // The report below names the marker of another archive and its restore.
            Ok(_) | Err(PublishError::OtherArchive { .. }) => {}
            Err(refused @ PublishError::NoMark { .. }) => {
                reported(report, &refusal_with_yes(&no_mark_refusal(&refused)))?;
                preview_ended(&claimed.pinned, END_OVER_A_MARKER, report)?;
                return Ok(Publication::Reported);
            }
            // The run with --yes can meet the same error, so the preview names no run.
            Err(error) => return Err(error.to_string()),
        }
        let pending = state::publish::pending_report(root).map_err(|error| error.to_string())?;
        return match pending {
            Some(pending) => {
                reported(report, &pending.to_string())?;
                preview_ended(&claimed.pinned, END_OVER_A_MARKER, report)?;
                Ok(Publication::Reported)
            }
            None => Ok(Publication::Build { finished: false }),
        };
    }
    hooks::before_the_finish();
    if let Some((over, expected)) = taken {
        let finished =
            state::publish::finish_restore_over(root, &claimed.accounts, expected.as_ref(), over)
                .map_err(|error| refused(&error, &super::restore_takeover::unfinished_refusal))?;
        hooks::after_the_finish();
        // Each finish counts as done, also one that only deleted the marker of a publication whose
        // file was in place: a refusal after it says that the finish came first.
        let (finished_any, moved) = match finished {
            state::publish::OverFinished::Nothing => (false, false),
            state::publish::OverFinished::Other(finished)
            | state::publish::OverFinished::Replaced(finished) => {
                let moved = matches!(finished, state::publish::Finished::Published(_));
                watching.has_finished();
                finished_reported(Some(finished), report)?;
                (true, moved)
            }
        };
        if let Err(error) = claimed.pinned.still_at_its_path() {
            return Err(match moved {
                true => format!(
                    "{error}. This run finished, in {SOME_ROOT}, the publication of a new state \
                     file that a stop cut short there. Nothing of this archive was placed"
                ),
                false => format!("{error}. Nothing was replaced"),
            });
        }
        return Ok(Publication::Build {
            finished: finished_any,
        });
    }
    let finished = state::publish::finish_restore(root, &claimed.accounts, restored)
        .map_err(|error| refused(&error, &PublishError::to_string))?;
    // The finish goes by the path, so the path must have named the state root that the restore
    // pinned and locked all the time. A finish in a directory put at the path in between acts on a
    // marker of that directory, and the restore stops here, with words of what it did there.
    // Else the answer `Same` would skip the files of a root that has none of them.
    hooks::after_the_finish();
    if !matches!(finished, state::publish::RestoreFinished::Nothing) {
        watching.has_finished();
    }
    if let Err(error) = claimed.pinned.still_at_its_path() {
        return Err(swapped_after_the_finish(&error.to_string(), &finished, run));
    }
    let moved = |finished: &state::publish::Finished| {
        matches!(finished, state::publish::Finished::Published(_))
    };
    let finished = match finished {
        state::publish::RestoreFinished::Same(finished) if run == Run::Again => {
            finished_reported(Some(finished), report)?;
            return Ok(Publication::Published);
        }
        // A restore writes its marker under its mark and deletes it before the mark. So a marker
        // with no mark is of a run whose state root moved away, and it proves no file in place.
        state::publish::RestoreFinished::Same(finished)
        | state::publish::RestoreFinished::Other(finished) => {
            let moved = moved(&finished);
            finished_reported(Some(finished), report)?;
            moved
        }
        state::publish::RestoreFinished::Reselected { finished, .. } => {
            let moved = moved(&finished);
            finished_reported(Some(finished), report)?;
            println!(
                "the restore of this archive that a stop cut short placed another selection of \
                 its entries, so this run builds again with its own"
            );
            moved
        }
        state::publish::RestoreFinished::Nothing => {
            if let Some(cleared) = state::publish::clear_staged(root, &claimed.accounts)
                .map_err(|error| error.to_string())?
            {
                println!(
                    "deleted {}, a marker that was never placed",
                    cleared.display()
                );
            }
            false
        }
    };
    Ok(Publication::Build { finished })
}

/// The directory where a run by the path worked while the state root moved. The look tells no
/// more: the state root can be back.
const SOME_ROOT: &str = "the state root or in a directory that took its place";

/// The refusal of a restore where the state root moved around the finish of a publication by the
/// path, `error`, with what `finished` did, in the state root or in the other directory. The
/// marker of a start or of a salvage there is finished as a start there would finish it. The marker
/// of a restore of this archive there is one that a start refuses: its finish published a state
/// file that an earlier run built from this archive, and the mark of that run there still stands.
pub(super) fn swapped_after_the_finish(
    error: &str,
    finished: &state::publish::RestoreFinished,
    run: Run,
) -> String {
    use state::publish::RestoreFinished;
    match finished {
        RestoreFinished::Nothing => format!("{error}. Nothing was replaced"),
        RestoreFinished::Other(_) => format!(
            "{error}. This run finished, in {SOME_ROOT}, the publication of a new state file that \
             a start or a salvage there began, as a start there would finish it. Nothing of this \
             archive was placed"
        ),
        RestoreFinished::Same(_) | RestoreFinished::Reselected { .. } if run == Run::First => {
            format!(
                "{error}. This run finished, in {SOME_ROOT}, the publication of a state file that \
                 an earlier restore of this archive there began, and that a stop cut short. No \
                 mark of a restore was there when this run started, so a start may not refuse. \
                 Keep the server stopped until a restore finishes"
            )
        }
        RestoreFinished::Same(_) | RestoreFinished::Reselected { .. } => format!(
            "{error}. This run finished, in {SOME_ROOT}, the \
             publication of a state file that an earlier restore of this archive there built, \
             and that a stop cut short. A start refuses that publication. The mark of that \
             restore there still stands, so a start there refuses until a restore there finishes"
        ),
    }
}

/// What a restore holds from its claim until it returns: the state root, held open, the lock of
/// the accounts, and the claim of the state root. They drop in this order, the order of the fields.
struct Claimed {
    /// The roots of the run, with the real path of the state root, which the watch gave.
    roots: Roots,
    /// The state root, held open with no link followed. The mark, the preflight, the sweep and the
    /// restored files go through it.
    pinned: state::backup::PinnedRoot,
    /// The hold of the accounts, which the finish of a publication and the publication of the
    /// build take.
    accounts: state::auth_lock::AuthLock,
    _claim: Owner,
}

/// What a refusal says of the disk after the run made the roots and took its locks, and before it
/// puts a file in place.
pub(super) const ROOTS_STAY: &str = "This run replaced nothing. A root or a lock file that it made \
                                     stays, and so does a mode that it gave one.";

/// Which run of a restore this is, decided once by the mark that stands, and passed to each step
/// that judges by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Run {
    /// No mark stands.
    First,
    /// The mark of this archive stands: a run again of a restore that did not finish.
    Again,
    /// The mark of another archive stands, and this run replaces that restore.
    Takeover,
}

impl Run {
    /// Whether the mark of a restore stands for this run.
    pub(super) fn marked(self) -> bool {
        self != Self::First
    }
}

/// The mark at the start of each line of a preview that says a refusal of the run with --yes.
/// Only [`refusal_line`] writes it. [`Previewed`] notes it and takes it off, so no operator reads
/// it.
const REFUSES: &str = "\u{2}";

/// The words that start a refusal which does not say what it refuses.
const REFUSED: &str = "this restore is refused: ";

/// The line of a preview that says that the run with --yes refuses this restore for `why`.
pub(super) fn refused_with_yes(why: &str) -> String {
    let why = why.strip_prefix(REFUSED).unwrap_or(why);
    refusal_line(&format!("{REFUSED}{why}"))
}

/// The line of a preview that gives `refusal` of the run with --yes, whose own words say what the
/// run refuses.
pub(super) fn refusal_with_yes(refusal: &str) -> String {
    refusal_line(refusal)
}

/// The one writer of a line of a preview that says a refusal of the run with --yes.
fn refusal_line(words: &str) -> String {
    format!("{REFUSES}with --yes, {words}")
}

/// The ends of a preview, which [`Previewed`] writes as the lines above them allow: the end of a
/// dry run, and the end over the marker of a publication, of a restore and of a run that replaces
/// one.
pub(super) const END_OF_DRY_RUN: &str = "\u{1}the end of a dry run";
pub(super) const END_OVER_A_MARKER: &str = "\u{1}the end over a marker";
pub(super) const END_OF_A_TAKEOVER_OVER_A_MARKER: &str = "\u{1}the end of a takeover over a marker";

/// The report of a run, which holds whether a line of it said a refusal of the run with --yes,
/// and writes each end of a preview by it: a preview that said one does not ask for that run.
pub(super) struct Previewed<'a> {
    report: &'a mut dyn std::io::Write,
    refused: bool,
}

impl<'a> Previewed<'a> {
    pub(super) fn of(report: &'a mut dyn std::io::Write) -> Self {
        Self {
            report,
            refused: false,
        }
    }
}

impl std::io::Write for Previewed<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if let Some(line) = bytes.strip_prefix(REFUSES.as_bytes()) {
            self.refused = true;
            self.report.write_all(line)?;
            return Ok(bytes.len());
        }
        let refused = "nothing was replaced. The run with --yes is refused, as the lines above say";
        let end = match bytes {
            end if end == END_OF_DRY_RUN.as_bytes() => {
                Some("nothing was replaced. Run it again with --yes to do it")
            }
            end if end == END_OVER_A_MARKER.as_bytes() => Some("nothing was replaced"),
            end if end == END_OF_A_TAKEOVER_OVER_A_MARKER.as_bytes() => Some(
                "nothing was replaced. Run this again with --yes: it finishes that publication \
                 first, then replaces that restore",
            ),
            _ => None,
        };
        match end {
            Some(open) => {
                let line = match self.refused {
                    true => refused,
                    false => open,
                };
                self.report.write_all(line.as_bytes())?;
                Ok(bytes.len())
            }
            None => self.report.write(bytes),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.report.flush()
    }
}

/// The words of a refusal under a mark: [`MARK_STAYS`] where it is the mark of the archive of
/// `staged`, or where no archive is staged yet, and [`super::restore_takeover::TAKEOVER_STAYS`]
/// where it is the mark of another archive, which only a run that replaces that restore reaches.
pub(super) fn mark_stays(
    pinned: &state::backup::PinnedRoot,
    staged: Option<&state::backup::Staged>,
) -> &'static str {
    let other = staged.is_some_and(|staged| {
        matches!(
            state::backup::Mark::read(pinned),
            Ok(Some(mark)) if mark.fingerprint() != state::backup::fingerprint(&staged.manifest)
        )
    });
    match other {
        true => super::restore_takeover::TAKEOVER_STAYS,
        false => MARK_STAYS,
    }
}

/// What a refusal under the mark of an earlier run of a restore says of the node, in place of
/// "Nothing was replaced.": that run replaced files already.
pub(super) const MARK_STAYS: &str = "The mark of this restore stays. The server does not start, and \
                                     `tadoru secret set` refuses, until a run of this archive \
                                     finishes.";

/// The setup that a restore supports, checked on the pinned state root and the config root. Its
/// refusal says that nothing was `done`, or, where `done` is "replaced" and the mark of a run
/// stands, that the mark stays, with the words for the archive of `staged` ([`mark_stays`]).
fn setup_checked(
    pinned: &state::backup::PinnedRoot,
    roots: &Roots,
    done: &str,
    staged: Option<&state::backup::Staged>,
) -> Result<state::backup::Setup, String> {
    state::backup::supported_setup(pinned, &roots.config.path).map_err(|unsupported| {
        match done == "replaced" && state::backup::unfinished(pinned.path()) {
            true => format!(
                "this restore is refused: {unsupported} {}",
                mark_stays(pinned, staged)
            ),
            false if done == "changed" => {
                format!("this restore is refused: {unsupported} {ROOTS_STAY}")
            }
            false => format!("this restore is refused: {unsupported} Nothing was {done}."),
        }
    })
}

/// The refusal of a restore over a staged password of a change of the PKCS #12 file, readable or
/// not, or over a `secrets/node/` that does not list.
fn stage_checked(pinned: &state::backup::PinnedRoot) -> Result<(), String> {
    match front::secrets::stage_seen(pinned.descriptor()) {
        Ok(None) => Ok(()),
        // Under the mark of a restore, no start runs and `tadoru secret set` refuses, so neither
        // settles the stage.
        Ok(Some(file)) if state::backup::unfinished(pinned.path()) => Err(format!(
            "this restore is refused: {file} is a staged password of a change of the PKCS #12 \
             file that waits for its settle, and a restore here did not finish, so no start runs \
             and tadoru secret set refuses until it does. Instead, {}. {ROOTS_STAY}",
            super::restore_takeover::EMPTY_ROOT
        )),
        Ok(Some(file)) => Err(format!(
            "this restore is refused: {file} is a staged password of a change of the PKCS #12 \
             file that waits for its settle. Start the server once, or run tadoru secret set \
             tls_pkcs12_password with the server stopped. {ROOTS_STAY}"
        )),
        Err(error) => Err(format!(
            "this restore is refused: secrets/node does not list, so whether a staged password is \
             there is not known: {error}. {ROOTS_STAY}"
        )),
    }
}

/// `roots` with the real path of the state root that `watched` watches.
fn rooted(roots: &Roots, watched: &super::watched::Watched) -> Roots {
    let mut roots = roots.clone();
    roots.state.path = watched.watch().path().to_path_buf();
    roots
}

/// Warn, in a run again, of each state file that an earlier restore moved aside where no state file
/// stands: one can hold the accounts and the serial witness of the node, and the build takes
/// nothing from it. A name aside does not tell which is the newest.
fn aside_warned(
    pinned: &state::backup::PinnedRoot,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let aside = state::publish::asides_with_no_file(pinned.descriptor(), pinned.path())
        .map_err(|error| format!("this restore is refused: {error}. {MARK_STAYS}"))?;
    if aside.is_empty() {
        return Ok(());
    }
    reported(
        report,
        &format!(
            "warning: no state file stands in {}. Earlier restores moved these aside: {}. Each \
             can hold accounts and a serial witness of this node, and this restore takes nothing \
             from them. Keep them until the restore checks out",
            pinned.path().display(),
            names_of(&aside)
        ),
    )
}

/// The claim of the state root, the lock of the accounts, and the state root held open, where none of
/// `inputs` is a file of a root. A line of `report` names each directory of a root where the search
/// for them could not look.
fn claimed(
    roots: &Roots,
    inputs: &Inputs,
    watching: &Watching,
    report: &mut dyn std::io::Write,
) -> Result<Claimed, String> {
    // The lock of an older build first, before anything opens, makes or narrows a root: its
    // refusal changes nothing. The claim looks again.
    state::owner::refuse_older(&roots.state.path).map_err(|error| error.to_string())?;
    // A state root that is there is opened first, with no link followed, before a root is made or
    // the lock is taken. As root, it refuses a state root that another user owns, and so it makes
    // nothing there: a lock file or a root that root made would be root's, and the server could not
    // open it. Review found the lock made before the refusal.
    let pinned = match (
        watching.watch(),
        std::fs::symlink_metadata(&roots.state.path),
    ) {
        (Some(watch), _) => Some(
            state::backup::PinnedRoot::open_watched(watch).map_err(|error| error.to_string())?,
        ),
        // Something stands there now that was no directory when the run began. A directory made
        // since is watched from below, as one that the run makes.
        (None, Ok(_)) => {
            state::backup::PinnedRoot::open(&roots.state.path)
                .map_err(|error| error.to_string())?;
            None
        }
        (None, Err(_)) => None,
    };
    // The setup that a restore supports, by the paths of the roots, and no input of the run in a
    // root, before a root is made or narrowed and before a lock file is made: a refusal leaves the
    // disk as it was.
    let supported = |roots: &Roots, unchanged: &str, left: &str| {
        state::backup::supported_setup_at(&roots.state.path, &roots.config.path, inputs).map_err(
            |refused| {
                let changed = match &refused {
                    StartRefused::Setup(Unsupported::ProbeStays(_)) => {
                        format!("Remove it by hand. {left}")
                    }
                    _ => unchanged.to_owned(),
                };
                format!("this restore is refused: {refused} {changed}")
            },
        )
    };
    let passed_over = supported(roots, "Nothing was changed.", "Nothing else was changed.")?;
    passed_over_said(&passed_over, report)?;
    // The directories first, then the lock. A restore is the one command whose
    // whole point is that the state root may not be there, and the lock lives in it.
    restore_step("before the roots")?;
    config::make_roots(roots).map_err(|error| error.to_string())?;
    // A state root that the restore made is watched and opened now, before its claim, so the lock
    // and each step after it are of the directory that the run holds.
    let watched = watching
        .begin(&roots.state.path)
        .map_err(|error| format!("this restore is refused: {error}. {ROOTS_STAY}"))?;
    let roots = rooted(roots, watched);
    let pinned = match pinned {
        Some(pinned) => pinned,
        None => {
            // The search above found no state root. One that came since, before the restore made
            // its own, can hold an input, which the sweep of stale folders could then remove.
            let mut more = supported(&roots, ROOTS_STAY, ROOTS_STAY)?;
            more.retain(|directory| !passed_over.contains(directory));
            passed_over_said(&more, report)?;
            state::backup::PinnedRoot::open_watched(watched.watch())
                .map_err(|error| error.to_string())?
        }
    };
    watched.warn();
    let _claim = claim_or_make(&roots, RESTORE_WAY_OUT)?;
    // The gate and the lock of the accounts, exclusive, right after the claim and until the
    // restore returns (`Claimed` holds them), so the order is the claim, then these, then the lock
    // of the prune. A preview takes them too. An account command holds the lock shared for its
    // whole run, and a change that it made during the staging or the checks would go when the files
    // are replaced, so this waits for one that runs. The gate keeps a new one out while this waits.
    // Nothing until the restore returns starts another process, which would keep them past this
    // one.
    let accounts = accounts_lock(&roots, "restore", |waiting| {
        state::auth_lock::AuthLock::take_waiting(&roots.state.path, waiting)
    })?;
    restore_step("after the claim")?;
    Ok(Claimed {
        roots,
        pinned,
        accounts,
        _claim,
    })
}

/// A line for each directory of a root where the search for the inputs of the run could not look.
fn passed_over_said(
    directories: &[PathBuf],
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    for directory in directories {
        reported(
            report,
            &format!(
                "warning: {} does not open for this user, so the restore did not look for its \
                 archive or its passphrase file there. Keep both outside the state root and the \
                 config root",
                directory.display()
            ),
        )?;
    }
    Ok(())
}

/// The archive staged, with the line of the revision that it holds and the line of a MAC that
/// nothing checked. The archive and the passphrase are read through `inputs`, and `archive` is for the
/// words alone. The passphrase is read here, and drops once the stage is made.
fn staged_archive(
    (archive, pinned, yes, takeover): (&Path, &state::backup::PinnedRoot, bool, bool),
    inputs: &Inputs,
    version: &str,
    choices: (state::backup::WithoutMac, state::backup::names::Leave),
    report: &mut dyn std::io::Write,
) -> Result<state::backup::Staged, String> {
    let passphrase = inputs
        .passphrase_text()
        .map(|(file, text)| passphrase_in(file, text))
        .transpose()?;
    // The staging folders that a restore which stopped left in the state root: a run removes them
    // before it stages, under the claim of the state root, and a preview names them alone.
    let place =
        state::backup::staging::Place::state_root(pinned).map_err(|error| error.to_string())?;
    let prefix = state::backup::staging::RESTORE_PREFIX;
    let stale = match yes {
        true => state::backup::staging::stale_beside(&place, inputs)
            .map(|found| found.iter().map(ToString::to_string).collect()),
        false => state::backup::staging::left_in(&place, prefix).map(|found| {
            let said = |path: &PathBuf| {
                format!(
                    "with --yes, the restore removes {}, a staging folder that a restore which \
                     stopped left",
                    path.display()
                )
            };
            found.iter().map(said).collect::<Vec<String>>()
        }),
    };
    for line in stale.map_err(|error| error.to_string())? {
        reported(report, &line)?;
    }
    drop(place);
    // A refusal of the names, the pointer or the path of an entry of the archive is one that this
    // build gives on every volume, so where the mark of an earlier run stands it names the way out
    // of that run.
    let held = inputs.archive();
    let staged =
        state::backup::stage_leaving_out(pinned, held, version, passphrase.as_ref(), choices)
            .map_err(
                |refused| match state::backup::names::unrestorable(&refused.error) {
                    true => {
                        let restored_clash =
                            state::backup::names::in_restored_revision(&refused.error);
                        let read = refused.fingerprint.as_deref();
                        under_a_mark(
                            refused.error.to_string(),
                            (read, restored_clash, takeover),
                            pinned,
                        )
                    }
                    false => refused.error.to_string(),
                },
            )?;
    // Each older revision that the restore leaves out, before its mark and in its preview.
    for revision in staged.left_out() {
        reported(
            report,
            &format!(
                "revision {revision} of this archive is left out, as \
                 --leave-out-clashing-revisions asks: two of its names clash in case, so it is not \
                 restored, and a rollback to it is refused after this restore"
            ),
        )?;
    }
    #[cfg(test)]
    STAGE_IN_HOOK.with(|hook| {
        if let Some(run) = hook.borrow_mut().take() {
            run(&staged.directory.path().join("state"));
        }
    });
    archive_ledger_staged(&staged)?;
    super::restore_usable::pointer_checked(&staged).map_err(|refusal| {
        let read = state::backup::fingerprint(&staged.manifest);
        under_a_mark(refusal, (Some(read.as_str()), false, takeover), pinned)
    })?;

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

/// `refusal`, of an archive that no restore of this build takes as it is, with the way out of the
/// restore that did not finish where its mark stands in `pinned`, chosen once. `read` is the
/// fingerprint of the manifest that gave the refusal, where the stage read one. Where the mark is
/// of another archive, or of one that the words cannot tell, the way out is to finish the restore
/// of the mark first, and it comes before the refusal, whose own advice is for a run with no mark.
/// Where it is of this archive and the clash is in its restored revision (`restored_clash`), only
/// the build of before an upgrade, which began it, can finish it, and this build has no way yet.
/// Else the refusal and its advice stand, with a run again with the flags of the first run. The
/// words name the archive of the mark as a hint, since the first run wrote the path as it showed
/// it.
fn under_a_mark(
    refusal: String,
    (read, restored_clash, takeover): (Option<&str>, bool, bool),
    pinned: &state::backup::PinnedRoot,
) -> String {
    if !state::backup::unfinished(pinned.path()) {
        return refusal;
    }
    // A run that replaces the restore of another archive is refused for what this archive holds,
    // not for that mark, and that restore is the one that cannot finish.
    if takeover {
        return format!(
            "{refusal}. This run replaces the unfinished restore of another archive, and this \
             build refuses this archive for what it holds. Mend the archive or take another one, \
             and run this again. Where the words above send you to the build that wrote this \
             archive, do that with roots of its own, with --state-dir and --config-dir that name \
             other directories, since that build refuses the mark here. Then take the backup that \
             it writes for this run, here. {}",
            super::restore_takeover::TAKEOVER_STAYS
        );
    }
    let mark = state::backup::unfinished_path(pinned.path());
    let named = match state::backup::unfinished_archive(pinned) {
        Some(marked) => format!(
            "Its mark {} names the archive {}: check that it is the archive of the first run",
            mark.display(),
            marked.display()
        ),
        None => format!("Its mark is {}", mark.display()),
    };
    let marked = state::backup::unfinished_fingerprint(pinned);
    let same = marked.is_some() && marked.as_deref() == read;
    let keep = format!(
        "Keep the server stopped, and do not delete {} by hand",
        mark.display()
    );
    match (same, restored_clash) {
        (true, true) => format!(
            "{refusal}. A restore of this archive started here and did not finish. {named}. \
             Where the build of before an upgrade began it, finish it with that build, with the \
             roots, the passphrase file and the flags of its first run, without \
             --replace-unfinished, on a volume that tells case apart. Else replace it with another archive that this build takes: tadoru restore \
             <archive> --replace-unfinished, first without --yes. {keep}"
        ),
        (true, false) => format!(
            "{refusal}. A restore of this archive started here and did not finish. {named}. Run \
             it again with the flags of its first run, as the words above say, without \
             --replace-unfinished. Where the build of before an upgrade began it, finish it with that build, with the roots and the \
             passphrase file of its first run. Where it cannot finish, replace it with another \
             archive: tadoru restore <archive> --replace-unfinished, first without --yes. {keep}"
        ),
        (false, _) => format!(
            "A restore of another archive started here and did not finish, so this one cannot \
             run. Finish that restore first: {named}. Run its archive again with the roots, the \
             passphrase file and the flags of its first run, with this build, or with the build \
             of before an upgrade where that build began it. Where it cannot finish, replace it \
             with an archive that this build takes: tadoru restore <archive> \
             --replace-unfinished, first without --yes. {keep}. This archive is refused as well, \
             for what it holds: {refusal}"
        ),
    }
}

/// The mark of an unfinished restore here, held to the archive, and the run that it makes of this
/// one: a first run, a run again of the same archive, or a run that replaces the restore of another
/// archive, whose mark `taken_over` is, as its read under the claim found it. With it, the node mark
/// that the run goes by.
fn mark_checked(
    pinned: &state::backup::PinnedRoot,
    staged: &state::backup::Staged,
    taken_over: Option<state::backup::Mark>,
) -> Result<(Run, Option<state::NodeMark>, Option<state::backup::Mark>), String> {
    // A mark from another archive means a restore of something else started here and
    // did not finish. Finishing it with this archive would leave the files of this
    // one beside whatever of the other one this does not carry, and would clear the
    // mark that said so. Checked before the listing, so a dry run says it too. Found
    // by review. A run that replaces that restore checks its own way.
    // The mark is read once for the run, and the one read goes on to the list of the redactions.
    let takeover = taken_over.is_some();
    let mark = match taken_over {
        Some(mark) => Some(mark),
        None => state::backup::Mark::read(pinned).map_err(|error| error.to_string())?,
    };
    let run = match (&mark, takeover) {
        (None, _) => Run::First,
        (Some(_), true) => Run::Takeover,
        (Some(mark), false) => {
            mark.allows(pinned, &staged.manifest, &staged.sealed)
                .map_err(|error| error.to_string())?;
            Run::Again
        }
    };
    // The node mark that the first run decided by, which a run again takes. A run that replaces
    // the restore of another archive takes the mark of that run where it holds one, else
    // `unknown`, since that run may have replaced the ledger here.
    let line = match &mark {
        Some(mark) => mark.node_mark(pinned).map_err(|error| error.to_string())?,
        None => None,
    };
    let line = match run {
        Run::Takeover => Some(line.unwrap_or(state::NodeMark::Unknown)),
        Run::First | Run::Again => line,
    };
    Ok((run, line, mark))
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
            writeln!(report, "{}", refusal_with_yes(&refusal))
                .map_err(|error| format!("the preview failed: {error}"))?;
            staged.hold_back_query_log();
            None
        }
    };
    // What the plan says, which a dry run prints now, and a run with --yes after its mark, so no
    // line says that a restore goes on that a later check refuses.
    let mut query_log_lines = query_log_lines(query_log.as_ref());
    query_log_lines.extend(super::restore_query_log::old_log_line(staged));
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
    for line in tree_lines(staged) {
        writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))?;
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
    report: &mut dyn std::io::Write,
) -> Result<Vec<PathBuf>, String> {
    // The files of the tree of the query log in one line with their count.
    let tree = roots.state.path.join(query_log::backup::TREE);
    let (tree_files, replacing): (Vec<PathBuf>, Vec<PathBuf>) =
        state::backup::would_replace(staged, &roots.state.path)
            .into_iter()
            .partition(|path| path.starts_with(&tree));
    print_lines(&listing("this replaces", &replacing, ("file", "files")));
    if !tree_files.is_empty() {
        reported(
            report,
            &format!(
                "this replaces {} files of the tree of the query log in {}",
                tree_files.len(),
                tree.display()
            ),
        )?;
    }
    if replacing.is_empty() && tree_files.is_empty() {
        println!("nothing here will be replaced");
    }
    // What goes, as well as what is replaced. The sweep removes whatever the archive
    // does not carry from the directories it owns, and the preview used to say nothing
    // about those: an operator saw the replacements and not the deletions. Found by
    // review.
    // A dry run says the lines of the plan of the state file after its build, which can refuse.
    print_lines(&deletion_lines(
        staged,
        &roots.state.path,
        times.file_plan().filter(|_| yes),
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
        reported(report, &refusal_with_yes(&refusal))?;
    }
    // The room of the state root for the files that the restore puts in place: a preview says
    // what --yes would refuse. A run checks it after its build, right before its mark.
    if !yes && let Err(refusal) = state::backup::room_before_mark(staged, pinned) {
        reported(report, &refused_with_yes(&refusal.to_string()))?;
    }
    Ok(blockers)
}

/// What a restore finds of the state file before its mark: the names of the state file that stand
/// as no regular file, and else what the restore does with the file, or why it would refuse.
pub(super) struct TimesPlan {
    blockers: Vec<PathBuf>,
    /// `None` where a blocker stands, which refuses the restore first. The error is the refusal.
    file_plan: Option<Result<state::state_file::Planned, String>>,
}

impl TimesPlan {
    /// What the restore does with the state file, where it would not refuse.
    pub(super) fn file_plan(&self) -> Option<&state::state_file::Planned> {
        self.file_plan
            .as_ref()
            .and_then(|file_plan| file_plan.as_ref().ok())
    }
}

/// The plan of the state file under the pinned state root, read before anything prints, so the
/// preview and the refusals read one plan.
pub(super) fn times_planned(
    pinned: &state::backup::PinnedRoot,
    accounts: bool,
    witnessed: &WitnessRead<'_>,
) -> Result<(TimesPlan, Option<state::WitnessHere>), String> {
    // A name of the state file that stands as no regular file, such as a directory or a link,
    // which the build and the publication of the new state file refuse. Then the checks of the
    // file, on a copy of it in a scratch directory, so no file of the state root changes: a file
    // that is not the state file of this build, such as a file of another program, one that is no
    // database, or one that a later build wrote, refuses, and a part that does not read is made
    // again in the build. Where `accounts` says that the archive puts its accounts in place of
    // those here, accounts here that do not read are no refusal: the build takes the archive's.
    let blockers = state::backup::record_times_blockers(pinned).map_err(|error| {
        format!("what a restore would replace of the state file cannot be read: {error}")
    })?;
    // The witness of the node, read from the same copy of the file, gives the decision that the
    // plan reads: the run decides again after its preflight.
    let (here_marked, put_back_marked) = witnessed.marks;
    let leaves_witness = witnessed.copy || put_back_marked;
    let decide = |here: &state::WitnessHere| {
        config::decided_here(here, leaves_witness, UnixSeconds::new(witnessed.now))
    };
    let (file_plan, here) = match blockers.is_empty() {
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
    Ok((
        TimesPlan {
            blockers,
            file_plan,
        },
        here,
    ))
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
    /// Why the restore would refuse the state file that stands, if it would.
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
        reported(report, &refusal_with_yes(refusal))?;
    }
    // A name of the state file that stands as no regular file: it refuses the restore before the
    // mark, and the preview names it.
    let TimesPlan {
        blockers: times_blockers,
        file_plan,
    } = times;
    refused_or_named(
        yes,
        times_refusal(&times_blockers),
        &listing(
            "the state file cannot be replaced beside",
            &times_blockers,
            (
                "entry that is no regular file",
                "entries that are no regular file",
            ),
        ),
        report,
    )?;
    // A state file that the restore cannot replace: it refuses the restore before the mark, and the
    // preview names it.
    let times_unread = file_plan.and_then(Result::err);
    refused_or_named(
        yes,
        times_unread.clone(),
        &[format!(
            "the state file cannot be replaced at {}",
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
        reported(report, &refusal_with_yes(&refusal))?;
    }
    Ok(())
}

/// What the dry run reads of the checks before it.
struct DryRun<'a> {
    /// The state root of the run.
    pinned: &'a state::backup::PinnedRoot,
    /// The entries that stop the sweep.
    blockers: &'a [PathBuf],
    /// The plan of the query log, or none where the run with `--yes` refuses it.
    query_log: Option<&'a state::backup::QueryLogPlan>,
    /// What the checks past the sweep found.
    named: &'a Named,
    /// The run that the mark that stands makes of this one.
    run: Run,
    /// The lines of the plan of the state file, said once the build of the dry run ends.
    plan: &'a [String],
}

/// The dry run: the serial witness on scratch copies, the stub zones and the frozen journals as
/// the run with `--yes` judges them, and the line that nothing was replaced.
fn dry_run(
    roots: &Roots,
    staged: &state::backup::Staged,
    copy: Option<&state::SerialWitness>,
    at: i64,
    (dry, here): (restore_witness::DryStart, Option<state::WitnessHere>),
    checked: &DryRun<'_>,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let DryRun {
        pinned,
        blockers,
        query_log,
        named,
        run,
        plan,
    } = checked;
    // The dry run of the serial witness, on scratch copies of its stores, while the claim of
    // the state root holds every writer of them off.
    restore_step("before the dry run")?;
    // A place of a journal that does not read stops the run with `--yes` before every check below,
    // so the dry run names that refusal alone, and none that `--yes` does not give.
    if let Err(refusal) = places_readable(roots) {
        reported(report, &refused_with_yes(&refusal))?;
        return preview_ended(pinned, END_OF_DRY_RUN, report);
    }
    let witness = here.as_ref().map(|here| {
        restore_witness::kept_or_lost(
            config::decided_here(here, copy.is_some(), UnixSeconds::new(at)),
            dry.unknown(),
            at,
        )
    });
    // The ledger that the build of the dry run takes: the copy of the one that the restore puts in
    // place, which the dry run settles.
    let ledger = dry.ledger_file();
    let preview = restore_witness::preview(roots, staged, copy, at, (dry, checked.run), here)?;
    // The stub zones first, as the run with `--yes` judges them before the serial witness and
    // the frozen journals: over the copy of the ledger that the dry run settled, or not at all.
    let stub_refuses = match &preview.settled {
        Some(ledger) => stubs_preview(roots, staged, ledger, *run, report)?,
        None => preview.stubs_unjudged(roots, staged, *run, report)?,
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
    frozen_preview(
        roots,
        judged,
        &preview.refused,
        (staged, checked.run),
        report,
    )?;
    // The build of the state file, in the staging directory, as the run makes it in the state root:
    // a part of the node that the build cannot take refuses the run.
    if let Some(witness) = witness {
        let accounts = staged.accounts();
        let query_log_part = staged.query_log_part();
        let sources = state::state_file::BuildSources {
            accounts: accounts.as_deref(),
            witness,
            query_log: query_log_source(staged.places_tree(), query_log_part.as_deref()),
        };
        let built =
            state::state_file::restore_build(staged.directory.path(), &roots.state.path, &sources)
                .and_then(|build| state::state_file::restore_built(build, &ledger));
        match built {
            Ok(_) => {
                for line in *plan {
                    reported(report, line)?;
                }
            }
            Err(error) => {
                reported(
                    report,
                    &refused_with_yes(&unread_refusal_under(&error, *run)),
                )?;
            }
        }
    } else {
        for line in *plan {
            reported(report, line)?;
        }
    }
    // Replaced, rather than written. The roots and the lock file are there by now,
    // which review was right to call a write. Nothing of the installation was
    // touched, and that is what an operator is reading this line for.
    preview_ended(pinned, END_OF_DRY_RUN, report)
}

/// Write `end`, the end of a preview, once a last look finds the state root at its path: the lines
/// above it can else be of another directory.
fn preview_ended(
    pinned: &state::backup::PinnedRoot,
    end: &str,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    restore_step("before the end of a preview")?;
    pinned.still_at_its_path().map_err(|moved| {
        format!("the lines of this preview do not count: {moved}. Nothing was replaced")
    })?;
    reported(report, end)
}

/// The lock of the prune of a journal, taken after a backup that still copies lets it go: none
/// where the server never made its file.
fn prune_held(
    pinned: &state::backup::PinnedRoot,
) -> Result<Option<state::prune_lock::PruneLock>, String> {
    // The lock of the prune of a journal, exclusive, after the lock of the state root and before
    // anything is replaced, until the mark goes. A backup beside the server that still copies holds
    // it shared, and a restore under it would replace the ledger, the generations and the journals
    // while the backup reads them. So the restore waits for it, and says so. A file that the server
    // never made is held by no backup.
    let prune_lock = pinned.path().join(state::prune_lock::FILE);
    state::prune_lock::PruneLock::take_waiting_in(pinned.descriptor(), pinned.path(), || {
        eprintln!(
            "tadoru restore: a backup of this state root still copies it, and holds {}. The \
             restore waits for the backup to finish",
            prune_lock.display()
        );
        hooks::prune_waits();
    })
    .map_err(|error| error.to_string())
}

/// The preflight of the serial witness on its targets, with the stub zones and the build of the
/// state file, then the frozen journals, before the mark.
fn preflighted(
    roots: &Roots,
    (claimed, watching): (&Claimed, &Watching),
    staged: &state::backup::Staged,
    copy: Option<&state::SerialWitness>,
    (at, line, run): (i64, Option<state::NodeMark>, Run),
    report: &mut dyn std::io::Write,
) -> Result<restore_witness::Preflown, String> {
    // Each place of a journal must read first: each check below reads it, and a way out below
    // names a command that reads it by its path.
    places_readable(roots)?;
    // A publication of a new state file that a stop cut short is finished first, as each start
    // finishes it, so the preflight reads the witness of the file that the next start opens. It
    // deletes a build that no marker names. The finish decides nothing: its marker named the new
    // file before the stop.
    let finished = state::state_file::restore_finish(&claimed.pinned, &claimed.accounts)
        .map_err(|error| format!("{}. Nothing was replaced", unread_refusal(&error)))?;
    if finished.is_some() {
        watching.has_finished();
    }
    finished_reported(finished, report)?;
    let preflown = restore_witness::preflight(
        roots,
        (&claimed.pinned, staged),
        copy,
        (at, line, run),
        report,
    )?;
    // The lines of the merge into the build, which the report holds, as a dry run gives them.
    for line in preflown.restored.lines() {
        reported(report, &line)?;
    }
    frozen_at_restore(roots, (staged, &preflown.node_at, run), report)?;
    restore_step("after the preflight")?;
    Ok(preflown)
}

/// The mark of an unfinished restore, with the list of the redactions of `keep` inside it, and the
/// lines of the query log that a run with `--yes` says after it. Only once that mark is durable does
/// the list of a mark of an older form beside it go, since a cut before could still give back the
/// older mark. Where that list stands and does not read, the mark keeps the older form, with the
/// list beside it.
fn marked(
    (pinned, watching, run): (&state::backup::PinnedRoot, &Watching, Run),
    (archive, node): (&Path, state::NodeMark),
    (staged, keep): (&state::backup::Staged, &super::restore_query_log::Keep),
    query_log_lines: &[String],
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    restore_step("before the mark")?;
    // The plan, the checks and the build read the node by the path, so none of them counts where
    // the state root moved meanwhile. The look before the mark also keeps the mark of an earlier
    // run as it is.
    pinned.still_at_its_path().map_err(|moved| {
        let stays = match run {
            Run::First => "Nothing was replaced",
            Run::Again => MARK_STAYS,
            Run::Takeover => super::restore_takeover::TAKEOVER_STAYS,
        };
        format!("this restore is refused before its mark: {moved}. {stays}")
    })?;
    restore_step("at the write of the mark")?;
    // Before anything is replaced. A restore is several durability domains and
    // cannot be one atomic step, so a failure halfway leaves configuration from the
    // archive beside credentials from the installation that was here. That mixture
    // starts and looks like a working server. The mark is what stops it, and it goes
    // when the revision is recorded. Found by review.
    match keep {
        super::restore_query_log::Keep::Mark(list) => {
            state::backup::mark_unfinished_holding(
                pinned,
                archive,
                (&staged.manifest, &staged.sealed),
                node,
                list,
            )
            .map_err(|error| unmarked(pinned, (watching, run), staged, &error))?;
            watching.has_marked();
            hooks::mark_written();
            if let Err(error) = state::backup::kept_list::removed(pinned) {
                reported(
                    report,
                    &format!(
                        "warning: the list of the redactions of an older form beside the mark was \
                         not removed, or its removal may not be durable: {error}. The mark holds \
                         the list now, so a later run or start removes that file"
                    ),
                )?;
            }
        }
        super::restore_query_log::Keep::Legacy | super::restore_query_log::Keep::LegacyLost => {
            state::backup::mark_unfinished(pinned, archive, &staged.manifest, &staged.sealed, node)
                .map_err(|error| unmarked(pinned, (watching, run), staged, &error))?;
            watching.has_marked();
        }
    }
    for line in query_log_lines {
        writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))?;
    }
    restore_step("after the mark")?;
    Ok(())
}

/// The refusal of a run whose write of the mark failed with `error`, by the mark that stands now:
/// the new mark can stand already where only the sync after it failed.
fn unmarked(
    pinned: &state::backup::PinnedRoot,
    (watching, run): (&Watching, Run),
    staged: &state::backup::Staged,
    error: &state::StoreError,
) -> String {
    let ours = state::backup::fingerprint(&staged.manifest);
    let stays = match (state::backup::Mark::read(pinned), run) {
        (Ok(Some(mark)), _) if mark.fingerprint() == ours => {
            watching.has_marked();
            MARK_STAYS
        }
        (Ok(Some(_)), Run::Takeover) => super::restore_takeover::TAKEOVER_STAYS,
        (Ok(_), _) => "Nothing was replaced.",
        (Err(unread), _) => {
            watching.reads_no_mark();
            return format!(
                "{error}. Also, {unread}. So this run cannot say which mark stands. No file of \
                 the archive was placed. Keep the server stopped, and correct the error of the \
                 read of the mark first. Then {}",
                watching.again()
            );
        }
    };
    match watching.has_moved() {
        // The sentence of the move names the next run.
        true => format!("{error}. {stays}"),
        false => format!("{error}. {stays} Fix the cause, and {}", watching.again()),
    }
}

/// The files under the mark: the deletes, the place of the query log, and the files of the archive
/// put in place. The ledger is in the build of the state file.
fn files_placed(
    pinned: &state::backup::PinnedRoot,
    backups: Option<&state::prune_lock::PruneLock>,
    staged: &state::backup::Staged,
    query_log: Option<&state::backup::QueryLogPlan>,
) -> Result<(), String> {
    // The lock of the prune holds every backup off until the mark goes.
    let _ = backups;
    // The ledger is in the build of the state file, which the publication puts in place after the
    // files.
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

/// The marker of the restore and the publication of its build, after every other file of the
/// archive is in place, with the lines of what went aside.
fn published(
    claimed: &Claimed,
    restored: state::publish::Restored,
    built: &state::state_file::Built,
) -> Result<(), String> {
    restore_step("before the publication")?;
    let published = state::backup::publish_restore(&claimed.pinned, &claimed.accounts, restored)
        .map_err(|error| {
            format!(
                "the files are restored and the state file is not yet: {error}. Run the same \
                 archive again"
            )
        })?;
    let witness = match &built.witness {
        state::state_file::WitnessRestored::Marked { .. } => {
            ", the serial witness with the mark of a lost history,"
        }
        state::state_file::WitnessRestored::Kept => ", the serial witness of the node,",
        state::state_file::WitnessRestored::Unmade => "",
    };
    println!(
        "a new state file with the accounts of {}{witness} and no time of records took the place \
         of the one here",
        match built.accounts {
            state::state_file::AccountsRestored::Kept => "this node",
            _ => "the archive",
        }
    );
    if !matches!(built.accounts, state::state_file::AccountsRestored::Kept) {
        println!(
            "the accounts of the archive took the place of those here, and its sessions ended, \
             because a session is one node's"
        );
    }
    // The file that went aside stays, so a restore that went wrong has its way back, and the
    // person deletes it.
    if !published.moved.is_empty() {
        let (holds, it) = match published.moved.len() {
            1 => ("holds", "it"),
            _ => ("hold", "them"),
        };
        println!(
            "the state file here went aside to {}, which still {holds} the accounts, the password \
             hashes and the sessions that this restore replaced: delete {it} once the restore \
             checks out",
            names_of(&published.moved)
        );
    }
    restore_step("after the publication")?;
    Ok(())
}

/// The manager of the restored configuration, with the serial witness open where a store stands.
fn manager_opened(roots: &Roots, holds: bool, at: i64) -> Result<ConfigManager, String> {
    // Over the roots that the restore made before its claim, with no look for the state file: a
    // restore into a state root that no start made is the one stopped command that makes it a
    // root, and the next start makes the state file.
    let manager = open_made(roots)?;
    restore_step("after the manager")?;

    // The process of the restore holds the witness while it records its revision, so the gate of
    // that revision moves each restored serial in its text and stops each zone that a fence or a
    // lost history stops. Only where a store stands after the merge: where the node has no witness
    // and the archive no copy, the next start is a first start.
    if holds {
        manager.witness().open_restored(UnixSeconds::new(at)).map_err(|error| {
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
    let revision = match manager.submit(command, now) {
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
                        Run::Again,
                        &roots.state.path,
                    )
                ));
            }
            return Err(format!(
                "the files are restored and the revision could not be recorded: {error}. \
                 Roll back to a revision that verifies, or replace this restore with an older \
                 archive: tadoru restore <archive> --replace-unfinished, first without --yes"
            ));
        }
    };

    for line in skipped_names_at_restore(skipped.as_ref(), revision.value()) {
        writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))?;
    }

    restore_step("after the adoption")?;
    Ok(revision.value())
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
    let snapshot = manager
        .snapshot_of(Revision::new(revision))
        .map_err(|error| {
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
    take(&mut || {
        #[cfg(test)]
        RESTORE_WAITS.with(|told| {
            if let Some(told) = told.borrow_mut().take() {
                let _ = told.send(());
            }
        });
        eprintln!("{}", accounts_wait_line(roots, command));
    })
    .map_err(|error| error.to_string())
}

/// What a restore or a rewrite says while it waits for an account command: the command holds the
/// lock of the accounts, and uses the state file that holds them.
pub(super) fn accounts_wait_line(roots: &Roots, command: &str) -> String {
    format!(
        "tadoru {command}: an account command is using {}, and holds {}. The {command} waits for \
         it to finish",
        roots.state.path.join(state::STATE_FILE).display(),
        roots.state.path.join(state::auth_lock::FILE).display()
    )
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
    /// Run once by a test on the staged state root of a restore, right as the stage returns the
    /// checked archive, before the restore reads any staged file.
    #[cfg(test)]
    pub(super) static STAGE_IN_HOOK: std::cell::RefCell<Option<StagedHook>> =
        const { std::cell::RefCell::new(None) };
    /// Told once, where a test set it, when a restore finds the lock of the accounts held and is
    /// about to wait for it.
    #[cfg(test)]
    pub(super) static RESTORE_WAITS: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> =
        const { std::cell::RefCell::new(None) };
}

/// A step of a restore, where a test can stop it to hold what a rerun of the same archive does
/// there, or run something on its thread. Outside tests it does nothing.
pub(super) fn restore_step(step: &'static str) -> Result<(), String> {
    hooks::step_reached(step);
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
/// directories, then the state file whose times of records it empties, where `times` gives its
/// plan. The run with `--yes` takes its lines from here, so a test reads what it says. A dry run
/// passes no plan, and says the line of the state file after its build, which can refuse.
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
    // The files of the tree of the query log here in one line with their count, and each file that
    // it set aside by its name.
    let tree = state_root.join(query_log::backup::TREE);
    let (tree_files, removing): (Vec<PathBuf>, Vec<PathBuf>) = removing
        .into_iter()
        .partition(|path| path.starts_with(&tree));
    let mut lines = match tree_files.is_empty() || !removing.is_empty() || !emptied.is_empty() {
        true => deletions(&removing, &emptied),
        false => Vec::new(),
    };
    if !tree_files.is_empty() {
        lines.push(format!(
            "this deletes {} files of the tree of the query log in {}",
            tree_files.len(),
            tree.display()
        ));
    }
    let aside = tree.join(query_log::backup::SET_ASIDE);
    for path in tree_files.iter().filter(|path| path.starts_with(&aside)) {
        lines.push(format!(
            "  {}, which the query log set aside",
            path.display()
        ));
    }
    lines.extend(times_lines(times));
    Ok(lines)
}

/// The lines of what a restore does with the state file by the plan `times`: the finish of a
/// publication that a stop cut short, then the new file that takes its place.
fn times_lines(times: Option<&state::state_file::Planned>) -> Vec<String> {
    let mut lines = Vec::new();
    // The times of records, which no archive carries. A restore that finds no state file makes one
    // with no time in it, and says no line of it.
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
    match times.map(|times| &times.plan) {
        None | Some(state::state_file::StateFilePlan::NoFile) => {}
        Some(state::state_file::StateFilePlan::Renewed { file }) => lines.push(format!(
            "a new state file with the accounts of this node and no time of records takes the \
             place of {}, and the old one goes aside",
            file.display()
        )),
        Some(state::state_file::StateFilePlan::Salvage {
            file,
            problem,
            of_witness: true,
        }) => lines.push(format!(
            "the serial witness in {} comes back with the mark of a lost history ({problem}), so a \
             new state file with that witness and no time of records in it takes its place, and \
             the old one goes aside",
            file.display()
        )),
        Some(state::state_file::StateFilePlan::Salvage {
            file,
            problem,
            of_witness: false,
        }) => lines.push(format!(
            "the times of records in {} do not read ({problem}), so a new state file with no time \
             in it takes its place, and the old one goes aside",
            file.display()
        )),
        Some(state::state_file::StateFilePlan::Replaced { file, witness }) => {
            lines.push(replaced_line(file, *witness));
        }
    }
    lines
}

/// The line of the plan where the accounts of the archive go into a new state file in place of
/// `file`, by the decision `witness` for the serial witness. The build reads from `file` only what
/// the new file takes from the node: the witness where it stays or its rows read, and the ledger
/// where the archive carries none.
fn replaced_line(file: &Path, witness: state::state_file::RestoreWitness) -> String {
    match witness {
        state::state_file::RestoreWitness::Kept => format!(
            "a new state file with the accounts of the archive, the serial witness of {} and no \
             time in it takes its place, and the old one goes aside",
            file.display()
        ),
        state::state_file::RestoreWitness::Lost { .. }
        | state::state_file::RestoreWitness::Unowned { .. } => format!(
            "a new state file with the accounts of the archive, the serial witness with the mark \
             of a lost history and no time in it takes the place of {}, and the old one goes \
             aside",
            file.display()
        ),
        state::state_file::RestoreWitness::Unmade => format!(
            "a new state file with the accounts of the archive and no time in it takes the place \
             of {}, and the old one goes aside",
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
        "the restore cannot replace the state file, because {} is no \
         regular file. A restore opens the state file and its side files with no link followed, \
         and moves nothing at their names. Move it away by hand, then run the same archive again",
        first.display()
    ))
}

/// [`unread_refusal`], with the way out that is open under the mark of a restore where `run` stands
/// under one ([`super::restore_takeover::state_file_under_a_mark`]).
pub(super) fn unread_refusal_under(error: &state::state_file::StateFileError, run: Run) -> String {
    match run
        .marked()
        .then(|| super::restore_takeover::state_file_under_a_mark(error))
        .flatten()
    {
        Some(words) => format!("the restore cannot replace the state file, because {words}"),
        None => unread_refusal(error),
    }
}

/// The refusal of a restore that cannot replace the state file, for the reason of `error`, with the
/// advice of its kind.
pub(super) fn unread_refusal(error: &state::state_file::StateFileError) -> String {
    use state::StoreError;
    use state::state_file::StateFileError;
    let advice = match error {
        // Its words hold their own advice: for the part of the query log of the node, whether a
        // start salvages the file first, or the file goes away by hand.
        StateFileError::RestoreBegun { .. } | StateFileError::KeptQueryLogDamaged { .. } => {
            return format!("the restore cannot replace the state file, because {error}");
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
    format!("the restore cannot replace the state file, because {error}. {advice}")
}

/// Say in `report` the line of a publication of a new state file that a stop cut short, which the
/// restore finished: the names that went aside now. Where none moved now, the old file that went
/// aside before the stop, where a file stands at the name aside, or else that no old state file
/// stood, as on an empty state root.
fn finished_reported(
    finished: Option<state::publish::Finished>,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let line = match finished {
        None => return Ok(()),
        // Nothing moved now: either the stop came after the move of the old file, which then
        // stands at the name aside, or no old state file ever stood.
        Some(state::publish::Finished::Published(published)) if published.moved.is_empty() => {
            match std::fs::symlink_metadata(&published.aside) {
                Ok(_) => format!(
                    "a publication of a new state file that a stop cut short is finished: the old \
                     state file already went aside to {}",
                    published.aside.display()
                ),
                Err(_) => String::from(
                    "a publication of a new state file that a stop cut short is finished: the new \
                     file is now at the name of the state file, and no old state file stood",
                ),
            }
        }
        Some(state::publish::Finished::Published(published)) => format!(
            "a publication of a new state file that a stop cut short is finished: {} went aside \
             to {}",
            names_of(&published.moved),
            published.aside.display()
        ),
        Some(state::publish::Finished::MarkerDeleted) => String::from(
            "a publication of a new state file that a stop cut short is finished: its marker went",
        ),
    };
    reported(report, &line)
}

/// `paths`, each as it displays, in one line.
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
    settings::Node::read(&generations.directory(revision).join(settings::node::FILE))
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

/// Whether the state root `state_root` holds a state file, which holds the ledger, read with no
/// link followed: `false` where `state.sqlite` is not there, `true` where it is, and a refusal
/// where it or one of its side files (`-wal`, `-shm` and `-journal`) is anything but a regular file
/// of one name. SQLite opens a `-journal` with no `O_NONBLOCK` where it looks for a hot journal, so
/// a FIFO there would block that open. The check of the frozen zones opens that ledger, and a
/// restore of an archive with no ledger keeps it and moves its era, so a link, a file of another
/// kind, or a second name would take those opens and writes to a file that is not the state root's
/// alone. Review found a link to a file elsewhere opened, migrated and moved, the same open of the
/// frozen zones for an archive that carries a ledger, links at the side files, and hard links.
fn ledger_here(state_root: &Path) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt;

    let mut ledger = false;
    for side in std::iter::once("").chain(state::backup::SIDE_FILES) {
        let path = state_root.join(format!("{}{side}", state::STATE_FILE));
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

/// Whether the manifest of an archive lists the ledger, `parts/control.sqlite`, so the build of the
/// restore takes it in place of the ledger here.
pub(super) fn carries_ledger(manifest: &state::backup::Manifest) -> bool {
    let entry = state::backup::ledger_entry();
    manifest.entries.iter().any(|found| found.path == entry)
}

/// The ledger of a staged archive that carries one, copied from its database of the part alone into
/// a state file of its own in the staged state root, where each later read and write of the
/// archive's ledger goes: the check of its use, the settle and the era of the preflight, and the
/// build of the state file, which takes it whole.
pub(super) fn archive_ledger_staged(staged: &state::backup::Staged) -> Result<(), String> {
    let Some(file) = staged.ledger() else {
        return Ok(());
    };
    state::ControlStore::open_copy(&file, &staged.directory.path().join("state"))
        .map(drop)
        .map_err(|error| {
            format!(
                "this archive's command log is not one this build can read: {error}. Nothing was \
                 replaced"
            )
        })
}

/// How many replaced files are listed before the count takes over.
const REPLACING_SHOWN: usize = 10;

/// The fallback of [`hooks`] in a build without the tests or without debug assertions.
#[cfg(not(all(test, debug_assertions)))]
mod hooks {
    #[inline(always)]
    pub(super) fn before_the_prune_lock() {}

    #[inline(always)]
    pub(super) fn prune_waits() {}

    #[inline(always)]
    pub(super) fn before_the_finish() {}

    #[inline(always)]
    pub(super) fn after_the_finish() {}

    #[inline(always)]
    pub(super) fn mark_written() {}

    #[inline(always)]
    pub(super) fn step_reached(_: &str) {}
}

/// The points where a test steps into the hold of the lock of the prune and the finish of a
/// publication: each runs once what a test set on the thread of the restore. Only the tests with
/// debug assertions have them, as the tests that set them.
#[cfg(all(test, debug_assertions))]
pub(super) mod hooks {
    use std::cell::RefCell;

    /// What a test runs at a point of a restore, once.
    pub(crate) type Hook = std::thread::LocalKey<RefCell<Option<Box<dyn FnOnce()>>>>;

    thread_local! {
        /// Right before the restore takes the lock of the prune.
        pub(crate) static BEFORE_THE_PRUNE_LOCK: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
        /// Where the restore finds the lock of the prune held and is about to wait for it.
        pub(crate) static PRUNE_WAITS: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
        /// Right before the finish of a publication by the path.
        pub(crate) static BEFORE_THE_FINISH: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
        /// What a test runs at the step of a name, each once.
        static AT_STEPS: RefCell<Vec<AtStep>> = const { RefCell::new(Vec::new()) };
        /// Right after the finish of a publication by the path.
        pub(crate) static AFTER_THE_FINISH: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
    }

    type AtStep = (&'static str, Box<dyn FnOnce()>);

    /// Run `hook` once at the step `step` of the next restore on this thread that reaches it.
    pub(crate) fn at_step(step: &'static str, hook: impl FnOnce() + 'static) {
        AT_STEPS.with(|steps| steps.borrow_mut().push((step, Box::new(hook))));
    }

    /// Run the hook of `point`, where a test set one.
    fn run(point: &'static Hook) {
        if let Some(hook) = point.with(|hook| hook.borrow_mut().take()) {
            hook();
        }
    }

    /// Set the hook of `point` on this thread.
    pub(crate) fn set(point: &'static Hook, hook: impl FnOnce() + 'static) {
        point.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn before_the_prune_lock() {
        run(&BEFORE_THE_PRUNE_LOCK);
    }

    pub(super) fn prune_waits() {
        run(&PRUNE_WAITS);
    }

    pub(super) fn before_the_finish() {
        run(&BEFORE_THE_FINISH);
    }

    pub(super) fn after_the_finish() {
        run(&AFTER_THE_FINISH);
    }

    /// Right after the mark of a run is durable, and before the list of an older form beside it
    /// goes: the process ends there, as a crash would, where `TADORU_TEST_RESTORE_ABORT` names the
    /// step `mark:written`.
    pub(super) fn mark_written() {
        state::backup::stops::abort_at("mark:written");
    }

    /// At each step of a restore: the process ends there, as a crash would, where
    /// `TADORU_TEST_RESTORE_ABORT` names that step.
    pub(super) fn step_reached(step: &str) {
        state::backup::stops::abort_at(step);
        let at = AT_STEPS.with(|steps| {
            let mut steps = steps.borrow_mut();
            let at = steps.iter().position(|(named, _)| *named == step)?;
            Some(steps.remove(at).1)
        });
        if let Some(hook) = at {
            hook();
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/restore.rs"]
mod tests;
