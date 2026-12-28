//! The words of `tadoru restore`: the lines of its preview and of its run, its refusals, and the ends
//! of a preview.

use super::restore::Run;
use super::{Path, PathBuf};

/// `refusal` with its words that nothing changed, where a run finished the publication of a new
/// state file that a stop cut short first: they say that the finish came first.
pub(super) fn finished_first_said(refusal: &str) -> String {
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

/// Say `line` in `report`, or on standard error where the report fails, and nothing more where that
/// fails too: the restore finished, and its words change no exit status.
pub(super) fn warned(report: &mut dyn std::io::Write, line: &str) {
    if writeln!(report, "{line}")
        .and_then(|()| report.flush())
        .is_err()
    {
        let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("{line}\n"));
    }
}

/// The line of each shared secret of this node that a restore does not replace, by its path: in a
/// preview, and once the restore finished where `ended`. None of them holds a value.
pub(super) fn shared_lines(here: &[state::backup::SharedHere], ended: bool) -> Vec<String> {
    use state::backup::SharedHere;
    let line = |here: &SharedHere| match here {
        SharedHere::Stays { file, sealed } => {
            let what = match ended {
                true => "the restore left the shared secret of this node in place",
                false => "this leaves the shared secret of this node in place",
            };
            let why = match sealed {
                true => "no passphrase opened the secrets of the archive",
                false => "the archive holds no secret that goes in its directory",
            };
            format!("{what}: {}, because {why}", file.display())
        }
        SharedHere::Goes { file } => {
            let what = match ended {
                true => "the restore removed the shared secret of this node",
                false => "this removes the shared secret of this node",
            };
            format!(
                "{what}: {}, because the archive holds other secrets and not this one",
                file.display()
            )
        }
    };
    here.iter().map(line).collect()
}

/// The list of what comes back with the archive of `staged`, for the preview and for the end of the run: when
/// the archive was finished, then for each part whether it comes from the archive or stays, and what to do
/// again. A restore brings back what somebody revoked since, and nothing else says so.
pub(super) fn after_lines(staged: &state::backup::Staged) -> Vec<String> {
    let mut lines = vec![
        format!(
            "the archive was finished at {}. What was revoked or changed after that, or while the \
             backup ran, has to be done again for each part that comes from the archive:",
            utc(staged.manifest.created)
        ),
        String::from("the configuration comes from the archive, so each setting is the old one"),
        String::from(match staged.ledger() {
            Some(_) => {
                "the ledger comes from the archive, so the history of the changes since then is gone"
            }
            None => "the ledger of this node stays, because the archive carries none",
        }),
    ];
    if staged.accounts().is_some() {
        lines.extend(
            [
                "the accounts come from the archive, and each session ends:",
                "  an account that was turned off since is on again, with its tokens. Turn it off again",
                "  an account that was removed since is back, and one that was made since is gone",
                "  a token that was revoked since works again. Revoke it again",
                "  a password that was changed since is the old one. Change it again",
                "  a second factor that was removed since is back with its old seed, and one that was added since is gone",
                "  a recovery code that was used since works again. Each person with a second factor makes new codes",
                "  a role, a right or a membership that was taken away since is back. Take it away again",
                "  the history of the accounts and of the sessions since then is gone",
                "  `tadoru accounts` changes an account before the server starts",
            ]
            .map(String::from),
        );
    } else {
        let sealed = staged.sealed.contains(&state::backup::accounts_entry());
        let why = match sealed {
            true => "no passphrase opened those of the archive",
            false => "the archive carries none",
        };
        lines.push(format!("the accounts of this node stay, because {why}"));
    }
    if staged.brings_secrets() {
        lines.push(String::from(
            "the secrets come from the archive, such as the TSIG keys. A secret that was replaced \
             since is the old one. Replace it again. The keys of signed zones follow a rule of their \
             own: a key file that this node has stays",
        ));
    }
    lines
}

/// `at` as a date and a time in UTC.
fn utc(at: tadoru_core::UnixSeconds) -> String {
    let (days, rest) = (at.value().div_euclid(86_400), at.value().rem_euclid(86_400));
    let (year, month, day) = tadoru_core::retry::civil_from_days(days);
    let (hour, minute, second) = (rest / 3600, rest % 3600 / 60, rest % 60);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// What a refusal says of the disk after the run made the roots and took its locks, and before it
/// puts a file in place.
pub(super) const ROOTS_STAY: &str = "This run replaced nothing. A root or a lock file that it made \
                                     stays, and so does a mode that it gave one.";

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

/// A line of the preview in `report`.
pub(super) fn reported(report: &mut dyn std::io::Write, line: &str) -> Result<(), String> {
    writeln!(report, "{line}").map_err(|error| format!("the preview failed: {error}"))
}

/// The `refusal` of some blockers, where there is one: the restore stops with `--yes`, and a dry
/// run says `lines`, which name each of them, and what `--yes` refuses.
pub(super) fn refused_or_named(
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

/// The lines that say what a restore is about to do to `paths`, each named by `kind`, singular
/// and plural: none where `paths` is empty.
pub(super) fn listing(what: &str, paths: &[PathBuf], (one, many): (&str, &str)) -> Vec<String> {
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
pub(super) fn deletions(files: &[PathBuf], directories: &[PathBuf]) -> Vec<String> {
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
/// directories, then each signed version that it keeps, then the state file whose times of records
/// it empties, where `times` gives its plan. The run with `--yes` takes its lines from here, so a
/// test reads what it says. A dry run passes no plan, and says the line of the state file after its
/// build, which can refuse.
pub(super) fn deletion_lines(
    staged: &state::backup::Staged,
    state_root: &Path,
    times: Option<&state::state_file::Planned>,
) -> Result<Vec<String>, String> {
    let mut removing = state::backup::would_remove_pending_lists(state_root);
    // The files of the copies of the secondary zones, which the restore deletes after the record
    // of the owed lists. A `zones` that does not read refuses the restore here, before its mark.
    removing.extend(super::restore_zones::zone_deletes(state_root)?);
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
    lines.extend(super::restore_zones::kept_signed_lines(state_root));
    lines.extend(times_lines(times));
    Ok(lines)
}

/// The lines of what a restore does with the state file by the plan `times`: the finish of a
/// publication that a stop cut short, then the new file that takes its place.
pub(super) fn times_lines(times: Option<&state::state_file::Planned>) -> Vec<String> {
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
pub(super) fn entry_blocker_lines(blockers: &[PathBuf]) -> Vec<String> {
    listing(
        "this cannot delete",
        blockers,
        ("entry that is no file", "entries that are no file"),
    )
}

/// The refusal of a restore where `blockers` stand at names of the state file, naming the first,
/// or `None` where nothing does.
pub(super) fn times_refusal(blockers: &[PathBuf]) -> Option<String> {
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
pub(super) fn finished_reported(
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
pub(super) fn names_of(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The lines that a restore says of its plan of the query log: why it leaves the log of the archive
/// out, or what the next start reports of the store in memory that it leaves as an old copy, and an
/// older copy whose record it ends since the record keeps one old copy only.
pub(super) fn query_log_lines(plan: Option<&state::backup::QueryLogPlan>) -> Vec<String> {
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
pub(super) fn restored_storage(
    staged: &state::backup::Staged,
) -> Result<query_log::Storage, String> {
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
pub(super) fn side_refusal(blockers: &[PathBuf]) -> Option<String> {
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
pub(super) fn pending_refusal(blockers: &[PathBuf]) -> Option<String> {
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
pub(super) fn blocker_lines(blockers: &[PathBuf]) -> Vec<String> {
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
pub(super) fn blocked_restore(blockers: &[PathBuf]) -> Option<String> {
    let first = blockers.first()?;
    Some(format!(
        "the restore cannot remove the directories that hold {}, because a restore follows no \
         link and removes only files and directories. Remove it by hand, then run the same archive \
         again",
        first.display()
    ))
}

/// How many replaced files are listed before the count takes over.
const REPLACING_SHOWN: usize = 10;
