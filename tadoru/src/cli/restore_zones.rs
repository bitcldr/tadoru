//! What a restore says of the frozen journals and of the stub zones of the state root here, in its
//! dry run and in its run with `--yes`.

use super::restore_witness::restored_directory;
use super::{ConfigManager, Path, Roots, Serial};
use tadoru_core::Revision;

/// One line of a restore with `--yes` about a frozen journal of the state root: a warning where
/// the restore goes on over it, and a refusal where a thaw takes it ([`frozen_lines`]).
pub(super) struct FrozenLine {
    /// The zone of the journal, or `None` for the warning that the state root does not say which
    /// zone a frozen journal holds.
    zone: Option<zone::ZoneId>,
    pub(super) refuses: bool,
    pub(super) line: String,
}

/// The lines of a restore with `--yes` about the frozen journals that `classified` judges
/// ([`config::StoppedHandle::frozen_at_restore`]), or about why the manager did not judge them: one
/// warning, and the restore goes on. The run and its dry run take their lines from here, so the dry
/// run says what `--yes` does with each journal. `classified` holds the running revision too.
/// `restored` is the revision that the restore puts back, which the start after it serves.
fn frozen_lines(
    classified: Result<Classified, String>,
    restored: &Restored,
    run: super::restore::Run,
) -> Vec<FrozenLine> {
    use zone_store::journal::FrozenAtRestore;
    let (running, journals) = match classified {
        Ok(classified) => classified,
        Err(why) => {
            return vec![FrozenLine {
                zone: None,
                refuses: false,
                line: format!(
                    "warning: a journal here ends in a freeze, and the state root does not say \
                     which zone it holds ({why}). The restore goes on, and the freeze stays in the \
                     journal"
                ),
            }];
        }
    };
    journals
        .into_iter()
        .map(|(zone, at)| {
            let (refuses, line) = match at {
                // Under the mark of a restore, the thaw with the server stopped stays open, so it
                // comes first, and the empty state root is the last way.
                FrozenAtRestore::Held(freeze) if run.marked() => (
                    true,
                    format!(
                        "zone {zone} is frozen at serial {}, and a restore would leave its files \
                         apart from the revision it puts back. With the server stopped, thaw it \
                         first with tadoru zone thaw {zone}, which runs under the mark of a \
                         restore, then run this again. Where that thaw is refused, {}",
                        freeze.serial,
                        super::restore_takeover::EMPTY_ROOT
                    ),
                ),
                FrozenAtRestore::Held(freeze) => (
                    true,
                    format!(
                        "zone {zone} is frozen at serial {}, and a restore would leave its files \
                         apart from the revision it puts back: thaw it first with tadoru zone thaw \
                         {zone}, then restore",
                        freeze.serial
                    ),
                ),
                FrozenAtRestore::Orphan(freeze) => {
                    (false, orphan(&zone, freeze.serial, restored.holds(&zone)))
                }
                FrozenAtRestore::HeldStub(freeze) => (
                    false,
                    held_stub(&zone, freeze.serial, restored.holds(&zone)),
                ),
                FrozenAtRestore::Damaged(freeze) => {
                    (false, damaged(&zone, freeze.serial, restored.holds(&zone)))
                }
                FrozenAtRestore::Waiting(freeze) => {
                    (false, waiting(&zone, freeze.serial, running, restored))
                }
            };
            FrozenLine {
                zone: Some(zone),
                refuses,
                line,
            }
        })
        .collect()
}

/// The running revision of `manager`, and how a restore takes each frozen journal `journals` of its
/// state root ([`config::StoppedHandle::frozen_at_restore`]).
fn classify(
    manager: &ConfigManager,
    journals: Vec<(zone::ZoneId, zone_store::journal::FrozenJournal)>,
) -> Result<Classified, config::CommandError> {
    let running = manager
        .generations()
        .current()
        .map_err(config::CommandError::Invalid)?;
    Ok((
        running.map(Revision::value),
        manager.stopped().frozen_at_restore(journals)?,
    ))
}

/// The refusal of a restore where a place of a journal of the state root cannot be read, as
/// `unread` says, with `way_out`, the way out of that place: a link, anything but a regular file
/// where the journal belongs, anything but a directory where a directory belongs, or a read that
/// fails. Such a place can hold a freeze, so the restore is refused rather than judge the state
/// root without it.
fn unread_refusal(unread: &dyn std::fmt::Display, way_out: &str) -> String {
    format!(
        "a journal here cannot be judged: {unread}. A restore reads each journal of the state root \
         to see whether it ends in a freeze, and it reads only a regular file, through no link. \
         {way_out}. Then restore"
    )
}

/// The check of a restore that each place of a journal of the state root reads
/// ([`unread_refusal`]), before any other check of its journals: those of the stub zones, of the
/// serial witness and of the frozen journals read the same places, and the ways out of their
/// refusals name commands that read them too. The run with `--yes` and its dry run make it at the
/// same point.
pub(super) fn places_readable(roots: &Roots) -> Result<(), String> {
    zone_store::journal::frozen_zones(&roots.state.path)
        .map(|_| ())
        .map_err(|unread| unread_refusal(&unread, unread.way_out()))
}

/// How the dry run of a restore judges the frozen journals of the state root.
pub(super) enum Judged<'a> {
    /// Over the scratch copy of the ledger in this directory, as the run judges them.
    Over(&'a Path),
    /// Not at all: a refusal named above stops the run with `--yes` before it judges them.
    StoppedAbove,
    /// Not at all: the dry run could not write its scratch copies of the stores, which the run
    /// makes none of.
    Unwritten,
}

/// What the dry run of a restore says of the frozen journals of the state root, written to
/// `report`. It judges them as the run does, with a manager over the files of the node and the
/// scratch copy of the ledger that `judged` names, which the dry run of the witness settled, so it
/// opens no database of the node. A journal that the dry run of the witness refused already, by its
/// zone in `refused`, is not named again.
///
/// The run with `--yes` judges no frozen journal past a refusal. So where a refusal named above
/// stops the run before this check, and where one journal refuses, each journal that does not
/// refuse is named from its file with words that say so, and none with the warning that the restore
/// goes on. The refusals come first, so "above" holds. Where the dry run could not write its copy
/// of the ledger, each journal is named from its file with words that say the dry run could not
/// judge it. Where a place of a journal cannot be read ([`unread_refusal`]), it names the refusal
/// of the run with `--yes` alone, since that place can hold a freeze of any zone.
pub(super) fn frozen_preview(
    roots: &Roots,
    judged: Judged<'_>,
    refused: &std::collections::BTreeSet<zone::ZoneId>,
    (staged, run): (&state::backup::Staged, super::restore::Run),
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let say = |report: &mut dyn std::io::Write, line: &str| {
        writeln!(report, "{line}").map_err(|error| format!("the preview failed: {error}"))
    };
    let journals = match zone_store::journal::frozen_zones(&roots.state.path) {
        Ok(journals) => journals,
        Err(unread) => {
            return say(
                report,
                &super::restore_lines::refused_with_yes(&unread_refusal(&unread, unread.way_out())),
            );
        }
    };
    if journals.is_empty() {
        return Ok(());
    }
    let serials: Vec<(zone::ZoneId, Serial)> = journals
        .iter()
        .filter(|(zone, _)| !refused.contains(zone))
        .map(|(zone, journal)| {
            let (zone_store::journal::FrozenJournal::Whole(freeze)
            | zone_store::journal::FrozenJournal::Damaged(freeze)) = journal;
            (zone.clone(), freeze.serial)
        })
        .collect();
    let unjudged = |zone: &zone::ZoneId, serial: Serial| {
        format!(
            "zone {zone} is frozen at serial {serial} by its journal here. With --yes, the \
             refusal above stops this restore before it judges that journal. Once that refusal \
             is gone, a dry run says whether --yes refuses the restore for it"
        )
    };
    let ledger = match judged {
        Judged::Over(ledger) => ledger,
        Judged::StoppedAbove => {
            for (zone, serial) in &serials {
                say(report, &unjudged(zone, *serial))?;
            }
            return Ok(());
        }
        Judged::Unwritten => {
            for (zone, serial) in &serials {
                say(
                    report,
                    &format!(
                        "zone {zone} is frozen at serial {serial} by its journal here. The dry \
                         run could not write its scratch copies in the staging directory, a \
                         folder in the state root that the restore removes, so it could not judge \
                         that journal. Free space on the disk of the state root to see whether \
                         --yes refuses the restore for it"
                    ),
                )?;
            }
            return Ok(());
        }
    };
    // A refusal names the files of the node, and no path of their copies.
    let here = |why: String| {
        why.replace(
            &ledger.display().to_string(),
            &roots.state.path.display().to_string(),
        )
    };
    let classified = ConfigManager::open_beside_ledger_at(roots, ledger)
        .and_then(|manager| classify(&manager, journals))
        .map_err(|error| here(error.to_string()));
    let lines: Vec<FrozenLine> = frozen_lines(classified, &restored_of(staged), run)
        .into_iter()
        .filter(|frozen| {
            frozen
                .zone
                .as_ref()
                .is_none_or(|zone| !refused.contains(zone))
        })
        .collect();
    if !lines.iter().any(|frozen| frozen.refuses) {
        for frozen in &lines {
            say(report, &frozen.line)?;
        }
        return Ok(());
    }
    for frozen in lines.iter().filter(|frozen| frozen.refuses) {
        say(
            report,
            &super::restore_lines::refused_with_yes(&frozen.line),
        )?;
    }
    for (zone, serial) in &serials {
        let refuses = lines
            .iter()
            .any(|frozen| frozen.refuses && frozen.zone.as_ref() == Some(zone));
        if !refuses {
            say(report, &unjudged(zone, *serial))?;
        }
    }
    Ok(())
}

/// The warning of a restore over the stub `zone` of the running revision, over a whole journal
/// that ends in the freeze at `serial`. A first run that changes the stub is refused before this,
/// for its trace of a journal ([`stub_lines`]), so the restored revision drops it, or holds it as
/// it is where `restored` says that it holds the zone as a stub. A run again of the same archive
/// takes that refusal as a warning, so the restored revision can make the zone a primary, whose
/// journal the start reads: it serves the zone frozen or stops it ([`frozen_after`]). A thaw takes
/// no stub, so the way out of a refusal is its deletion, and the restore of such a stub goes on.
fn held_stub(zone: &zone::ZoneId, serial: Serial, restored: Holds) -> String {
    let what = format!(
        "warning: zone {zone} is a stub zone over a journal that ends in the freeze at serial \
         {serial}"
    );
    match restored {
        Holds::Stub => format!(
            "{what}, and the restored revision holds the stub as it is. A stub reads no journal, \
             so the journal stays. The restore goes on"
        ),
        Holds::Primary => format!(
            "{what}, and the restored revision holds the zone as a primary zone: {}. The restore \
             goes on",
            frozen_after(zone, "the start after the restore serves it")
        ),
        Holds::None => format!(
            "{what}, and the restored revision holds no such zone, so the journal stays, and a \
             primary made again at that id is published frozen. The restore goes on"
        ),
    }
}

/// The lines of a restore about the stub zones of the running revision that `stubs` judges
/// ([`config::StoppedHandle::stubs_at_restore`]): a refusal for each stub that holds the journal of a
/// primary zone and that the restore changes, or why the manager could not judge them, as one
/// warning, after which the restore goes on. In a run again of this archive each refusal is a
/// warning: the first run passed the check before its mark, or a build without it started that
/// restore, and the server does not start under the mark. A run that replaces the restore of
/// another archive judges the stubs as a first run, with a way out that needs no start, and takes
/// stubs that it cannot judge as a warning.
pub(super) fn stub_lines(
    stubs: Result<Vec<(zone::ZoneId, config::StubAtRestore)>, String>,
    run: super::restore::Run,
) -> Vec<FrozenLine> {
    use super::restore::Run;
    let stubs = match stubs {
        Ok(stubs) => stubs,
        // A first run refuses what it cannot judge, as it refuses a stub that it judges; a run
        // again of the same archive goes on, as for a judged one.
        Err(why) => {
            let cannot = format!(
                "this restore cannot tell which zones of the running revision are stub zones that \
                 hold the journal of a primary zone ({why})"
            );
            return vec![FrozenLine {
                zone: None,
                refuses: run == Run::First,
                line: match run {
                    Run::First => format!(
                        "{cannot}, so it is refused. Make the record and the files of the running \
                         revision read, or roll back with tadoru config rollback to a revision whose \
                         record reads, then restore"
                    ),
                    Run::Again => format!(
                        "warning: {cannot}. A restore of this archive started here and did not \
                         finish, so this run goes on"
                    ),
                    // The restore of the other archive may have replaced the running revision, so
                    // what does not read here is no ground to keep the node stuck.
                    Run::Takeover => format!(
                        "warning: {cannot}. A restore of another archive started here and did not \
                         finish, and may have replaced the running revision, so this run goes on"
                    ),
                },
            }];
        }
    };
    stubs
        .into_iter()
        .filter_map(|(zone, at)| {
            let config::StubAtRestore::Changed { trace, primary } = at else {
                return None;
            };
            let how = match primary {
                true => "makes it a primary zone",
                false => "changes it",
            };
            let refusal = format!(
                "zone {zone} is a stub zone that holds the journal of a primary zone (found: \
                 {trace}), and this restore {how}. Delete the stub first: start the server, delete \
                 it with tadoru zone delete {zone} and stop the server, or with the server stopped \
                 roll back with tadoru config rollback to a revision that does not hold it. Then \
                 restore"
            );
            let line = match run {
                Run::First => refusal,
                Run::Again => format!(
                    "warning: {refusal}. A restore of this archive started here and did not \
                     finish, and its first run judged the stub zones before its mark, so this run \
                     goes on"
                ),
                // No start runs under the mark of the other restore, so the way out is the
                // rollback with the server stopped.
                Run::Takeover => format!(
                    "zone {zone} is a stub zone that holds the journal of a primary zone (found: \
                     {trace}), and this restore {how}. A restore of another archive started here \
                     and did not finish, so no start runs until a restore here finishes. Delete \
                     the stub first: with the server stopped, roll back with tadoru config \
                     rollback to a revision that does not hold it. Then run this again. Where no \
                     revision here lacks it, {}",
                    super::restore_takeover::EMPTY_ROOT
                ),
            };
            Some(FrozenLine {
                zone: Some(zone),
                refuses: run != Run::Again,
                line,
            })
        })
        .collect()
}

/// The line of what stands at each `signed.zone`, which a restore keeps. It only informs, so a
/// directory that does not read is a line too, and no refusal.
pub(super) fn kept_signed_lines(state_root: &Path) -> Vec<String> {
    use zone_store::secondary_copies::KeptSigned;
    let line = |kept: &KeptSigned| match kept {
        KeptSigned::File(path) => format!(
            "{} stays. It is a signed version of its zone, and this restore does not serve it: only \
             the end of the hold of the zone can",
            path.display()
        ),
        KeptSigned::Other(path, what) => format!(
            "{} stays. It is {what}, and no signed version of a zone, so the server does not read \
             it",
            path.display()
        ),
        KeptSigned::Unread(error) => format!(
            "warning: this restore cannot say which signed versions of zones stay ({error}). It \
             changes none of them"
        ),
    };
    zone_store::secondary_copies::kept_signed(state_root)
        .iter()
        .map(line)
        .collect()
}

/// The files of the zones that [`zones_cleaned`] deletes, for saying so before it does.
pub(super) fn zone_deletes(state_root: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    zone_store::secondary_copies::restore_deletes(state_root).map_err(|error| {
        format!("the copies of the secondary zones that a restore deletes cannot be read: {error}")
    })
}

/// What the run that only finishes a publication of this restore deletes and keeps of the zones.
pub(super) fn resumed_lines(state_root: &Path) -> Result<Vec<String>, String> {
    let mut lines = super::restore_lines::deletions(&zone_deletes(state_root)?, &[]);
    lines.extend(kept_signed_lines(state_root));
    Ok(lines)
}

/// The copy of each secondary zone, its check and what a start set aside: an archive holds none,
/// and a copy of this node judged against the rows that the restore brings would serve a serial
/// that its row never saw. Through the pinned state root, under the mark and at each run, so a
/// run after a crash deletes what the run before left, and the next start finds no copy.
///
/// The run that finishes a publication of this restore calls it too, before the finish: a build
/// before this one can have placed the files and left a next signed version.
pub(super) fn zones_cleaned(pinned: &state::backup::PinnedRoot) -> Result<(), String> {
    let copies =
        zone_store::secondary_copies::remove_for_restore(pinned.descriptor(), pinned.path())
            .map_err(|error| {
                format!(
                    "this restore is not finished, and the copies of the secondary zones were not \
                 all deleted, or a next signed version was not: {error}. Run the same archive again"
                )
            })?;
    if !copies.is_empty() {
        println!(
            "deleted {} files of the copies of secondary zones and of next signed versions",
            copies.len()
        );
    }
    Ok(())
}

/// What a restore with `--yes` says of the stub zones of the running revision ([`stub_lines`]):
/// the first refusal is the one it gives back, and where none is, each warning goes on `report`.
/// It reads the copy of the ledger of the node in `ledger`, as [`frozen_at_restore`] does, so it
/// opens no database of the node.
pub(super) fn stubs_at_restore(
    roots: &Roots,
    (staged, ledger): (&state::backup::Staged, &Path),
    run: super::restore::Run,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let stubs = ConfigManager::open_beside_ledger_at(roots, ledger)
        .and_then(|mgr| mgr.stopped().stubs_at_restore(&restored_directory(staged)))
        .map_err(|error| shown_here(roots, ledger, &error.to_string()));
    let lines = stub_lines(stubs, run);
    if let Some(refusal) = lines.iter().find(|line| line.refuses) {
        return Err(refusal.line.clone());
    }
    for line in lines {
        writeln!(report, "{}", line.line).map_err(|error| format!("the report failed: {error}"))?;
    }
    Ok(())
}

/// `why` with the path of the copy of the ledger in `ledger` named as the state root, which a
/// person knows: the copy goes with the restore.
fn shown_here(roots: &Roots, ledger: &Path, why: &str) -> String {
    why.replace(
        &ledger.display().to_string(),
        &roots.state.path.display().to_string(),
    )
}

/// What the dry run of a restore says of the stub zones of the running revision, judged over the
/// scratch copy of the ledger in `ledger` as the run judges them over the ledger here, so it opens
/// no database of the node. It gives back whether a stub refuses the run with `--yes`, which then
/// judges no frozen journal.
pub(super) fn stubs_preview(
    roots: &Roots,
    staged: &state::backup::Staged,
    ledger: &Path,
    run: super::restore::Run,
    report: &mut dyn std::io::Write,
) -> Result<bool, String> {
    let here = |why: String| {
        why.replace(
            &ledger.display().to_string(),
            &roots.state.path.display().to_string(),
        )
    };
    let stubs = ConfigManager::open_beside_ledger_at(roots, ledger)
        .and_then(|mgr| mgr.stopped().stubs_at_restore(&restored_directory(staged)))
        .map_err(|error| here(error.to_string()));
    let mut refuses = false;
    for line in stub_lines(stubs, run) {
        refuses |= line.refuses;
        let line = match line.refuses {
            true => super::restore_lines::refused_with_yes(&line.line),
            false => line.line,
        };
        writeln!(report, "{line}").map_err(|error| format!("the preview failed: {error}"))?;
    }
    Ok(refuses)
}

/// The warning of a restore over the journal of `zone`, which ends in the freeze at `serial` before
/// a damaged frame. The start after the restore reads the journal of each primary zone of the
/// restored revision, so it stops the zone where `restored` says that revision holds it as a
/// primary. A stub reads no journal, and no start reads the journal of a zone that the revision
/// does not hold, so the journal stays, until a primary zone is made at that id, and the check of
/// that generation stops it.
fn damaged(zone: &zone::ZoneId, serial: Serial, restored: Holds) -> String {
    match restored {
        Holds::Primary => format!(
            "warning: the journal of zone {zone} ends in the freeze at serial {serial} before a \
             damaged frame, so the start stops the zone. The restore goes on. After it, no journal \
             command and no thaw takes that journal. {}",
            config::journal_aside(zone)
        ),
        Holds::Stub => format!(
            "warning: the journal of zone {zone} ends in the freeze at serial {serial} before a \
             damaged frame, and the restored revision holds the zone as a stub zone, which reads \
             no journal. The restore goes on, the journal stays, and a primary zone made at that \
             id stops"
        ),
        Holds::None => format!(
            "warning: the journal of zone {zone} ends in the freeze at serial {serial} before a \
             damaged frame, and the restored revision holds no such zone. The restore goes on, \
             the journal stays, and a zone made again at that id stops"
        ),
    }
}

/// The warning of a restore over the whole journal of `zone`, which ends in the freeze at `serial`,
/// of a zone that the running revision does not hold, so no thaw takes it. The start after the
/// restore reads the journal of each primary zone of the restored revision, so where `restored`
/// says that revision holds it as a primary, the start serves it frozen or stops it
/// ([`frozen_after`]). A stub reads no journal, so where the revision holds it as a stub, and where
/// it does not hold it, the journal stays for a primary zone made at that id.
fn orphan(zone: &zone::ZoneId, serial: Serial, restored: Holds) -> String {
    match restored {
        Holds::Primary => format!(
            "warning: the journal of zone {zone} ends in the freeze at serial {serial}, and the \
             running revision holds no such zone, so no thaw takes it. The restored revision holds \
             the zone: {}. The restore goes on",
            frozen_after(zone, "the start after the restore serves it")
        ),
        Holds::Stub => format!(
            "warning: the journal of zone {zone} ends in the freeze at serial {serial}, and the \
             running revision holds no such zone, so no thaw takes it. The restored revision holds \
             the zone as a stub zone, which reads no journal, so the journal stays: {}. The \
             restore goes on",
            frozen_after(zone, "a primary zone made at that id is served")
        ),
        Holds::None => format!(
            "warning: the journal of zone {zone} ends in the freeze at serial {serial}, and \
             neither the running revision nor the restored one holds such a zone. The restore goes \
             on, and the journal stays: {}",
            frozen_after(zone, "a zone made again at that id is served")
        ),
    }
}

/// What a start does with a whole journal that ends in a freeze, for the zone that `served` names.
/// The start holds the journal to the history that the ledger records of it, and the ledger in
/// place after a restore is the archive's, or the one here where the archive carries none, so which
/// of the two it does is not known before the restore.
fn frozen_after(zone: &zone::ZoneId, served: &str) -> String {
    format!(
        "{served} frozen where the restored ledger holds the history of that journal, and else \
         the start stops the zone until tadoru zone journal settle-freeze {zone} states its freeze"
    )
}

/// The warning of a restore over the journal of `zone`, frozen at `serial`, whose thaw the running
/// revision `running` records and the journal does not hold yet. The thaw is in the record of that
/// revision, which the restore replaces. A restored revision whose own record holds a thaw that no
/// journal here holds refuses the restore before its mark, so this line meets only a restored
/// revision with no such thaw: the start after the restore finds the journal frozen, as for an
/// orphan, where the revision holds the zone as a primary. A stub reads no journal, so where it
/// holds the zone as a stub, no start takes the thaw, and the journal stays. Whether the restore
/// puts back that revision is the answer of that check, and not the number of the revision, which
/// repeats.
fn waiting(
    zone: &zone::ZoneId,
    serial: Serial,
    running: Option<u64>,
    restored: &Restored,
) -> String {
    let waits = format!("warning: a thaw of zone {zone} from the freeze at serial {serial}");
    match (running, restored.holds(zone)) {
        (running, Holds::Primary) => format!(
            "{waits} waits for the start in {}, which the restore replaces. The restored revision \
             holds the zone and not that thaw: {}. The restore goes on",
            revision_words(running),
            frozen_after(zone, "the start after the restore serves it")
        ),
        (running, Holds::Stub) => format!(
            "{waits} waits for the start in {}, which the restore replaces. The restored revision \
             holds the zone as a stub zone, which reads no journal, so no start takes that thaw. \
             The restore goes on, and the journal stays: {}",
            revision_words(running),
            frozen_after(zone, "a primary zone made at that id is served")
        ),
        (running, Holds::None) => format!(
            "{waits} waits for the start in {}, which the restore replaces, and the restored \
             revision holds no such zone. The restore goes on, and the journal stays: {}",
            revision_words(running),
            frozen_after(zone, "a zone made again at that id is served")
        ),
    }
}

/// `revision N`, or the words of no revision.
fn revision_words(revision: Option<u64>) -> String {
    match revision {
        Some(revision) => format!("revision {revision}"),
        None => String::from("the running revision"),
    }
}

/// The running revision, and how a restore takes each frozen journal of the state root.
type Classified = (
    Option<u64>,
    Vec<(zone::ZoneId, zone_store::journal::FrozenAtRestore)>,
);

/// The zones of the revision that a restore puts back, and those of them that it holds as stub
/// zones.
struct Restored {
    zones: std::collections::BTreeSet<zone::ZoneId>,
    stubs: std::collections::BTreeSet<zone::ZoneId>,
}

/// How the revision that a restore puts back holds a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holds {
    /// It holds no such zone.
    None,
    /// It holds the zone as a primary zone, whose journal the start reads.
    Primary,
    /// It holds the zone as a stub zone, which reads no journal.
    Stub,
}

impl Restored {
    /// How the restored revision holds `zone`.
    fn holds(&self, zone: &zone::ZoneId) -> Holds {
        match (self.zones.contains(zone), self.stubs.contains(zone)) {
            (false, _) => Holds::None,
            (true, true) => Holds::Stub,
            (true, false) => Holds::Primary,
        }
    }
}

/// The revision that the archive `staged` puts back: its zones, by the `zone.toml` of each under
/// `generations/<revision>/zones/` of its manifest, and its stub zones, read from the staged
/// generation ([`config::StubAtRestore::stubs_in`]). The dry run and the run with `--yes` both
/// take it from here, so they say the same of each frozen journal.
fn restored_of(staged: &state::backup::Staged) -> Restored {
    Restored {
        zones: restored_zones(&staged.manifest),
        stubs: config::StubAtRestore::stubs_in(&restored_directory(staged)),
    }
}

/// The zones of the revision that `manifest` puts back, by the `zone.toml` of each under
/// `generations/<revision>/zones/`.
pub(super) fn restored_zones(
    manifest: &state::backup::Manifest,
) -> std::collections::BTreeSet<zone::ZoneId> {
    let zones = Path::new("generations")
        .join(manifest.revision.to_string())
        .join(zone_store::zones::DIR);
    manifest
        .entries
        .iter()
        .filter_map(|entry| {
            let inside = entry.path.strip_prefix(&zones).ok()?;
            let mut parts = inside.components();
            let id = parts.next()?.as_os_str().to_str()?;
            let meta = parts.next()?.as_os_str();
            (meta == settings::zones::META && parts.next().is_none())
                .then(|| zone::ZoneId::new(id).ok())
                .flatten()
        })
        .collect()
}

/// What a restore with `--yes` says of the frozen journals of the state root: the first one that a
/// thaw takes is the refusal it gives back, and where none is, each one that no thaw takes is a
/// warning on `report`, which says that the restore goes on. A refusal writes no warning, so no
/// line says that a refused restore goes on. It opens the state root beside its owner, over the
/// copy of the ledger of the node in `ledger`, so it sweeps no staging directory, records no first
/// boot, and opens no database of the node. A place of a journal that cannot be read refuses the
/// restore ([`unread_refusal`]).
pub(super) fn frozen_at_restore(
    roots: &Roots,
    (staged, ledger, run): (&state::backup::Staged, &Path, super::restore::Run),
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let journals = zone_store::journal::frozen_zones(&roots.state.path)
        .map_err(|unread| unread_refusal(&unread, unread.way_out()))?;
    if journals.is_empty() {
        return Ok(());
    }
    let classified = ConfigManager::open_beside_ledger_at(roots, ledger)
        .and_then(|manager| classify(&manager, journals))
        .map_err(|error| shown_here(roots, ledger, &error.to_string()));
    let lines = frozen_lines(classified, &restored_of(staged), run);
    if let Some(refusal) = lines.iter().find(|frozen| frozen.refuses) {
        return Err(refusal.line.clone());
    }
    for frozen in lines {
        writeln!(report, "{}", frozen.line)
            .map_err(|error| format!("the report failed: {error}"))?;
    }
    Ok(())
}
