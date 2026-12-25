//! A run that replaces the unfinished restore of another archive: what it reads of that restore
//! before its claim, the second read of the mark under the claim, and the refusals before anything
//! of it is replaced. Each refusal says what to do next.

use std::rc::Rc;

use state::backup::inputs::Inputs;
use state::backup::{Mark, PinnedRoot, Staged};
use state::root_watch::RootWatch;

use super::Roots;

/// What a refusal of a run that replaces the restore of another archive says of the node, after
/// its claim and before its own mark: that mark stays, and what it keeps from running.
pub(super) const TAKEOVER_STAYS: &str = "Nothing was replaced. The mark of the unfinished restore \
                                         of another archive stays, so the server does not start, \
                                         and `tadoru secret set` refuses, until a restore here \
                                         finishes.";

/// The way of a separate empty state root, which works where no other does: the roots here stay as
/// they are, also a state root that is a mount point and cannot be renamed.
pub(super) const EMPTY_ROOT: &str = "keep the server stopped and the state root here as it is, \
                                     make a separate empty directory, and restore an archive into \
                                     it with tadoru restore <archive> --state-dir <that directory>, \
                                     without --replace-unfinished and first without --yes. That \
                                     run writes the config root that it is given, so give it its \
                                     own --config-dir where the config root here must stay";

/// The refusal of the merge of the serial witness under the mark of a restore, chosen by the type of
/// its error: the witness past its limit of apexes, and a row of it past its bound. Their way out
/// with no mark is a reset of the serial witness, which refuses under the mark, so the words name
/// another archive with the flag, or the separate empty state root. `None` for any other error.
pub(super) fn witness_under_a_mark(error: &config::WitnessRestoreError) -> Option<String> {
    use state::StoreError;
    let config::WitnessRestoreError::Merge(error) = error else {
        return None;
    };
    match error {
        StoreError::WitnessFull { rows, limit } => Some(format!(
            "the serial witness would hold {rows} apexes after the restore, {} over its limit of \
             {limit}, so the restore merges nothing. Its reset refuses under the mark of a \
             restore, so replace that restore with an archive whose serial witness holds fewer \
             apexes, with --replace-unfinished. Where none is at hand, {EMPTY_ROOT}",
            rows.saturating_sub(*limit)
        )),
        StoreError::WitnessPastBound { apex, .. } => Some(format!(
            "the serial witness here holds a row of {apex} past its bound, which the merge of this \
             archive meets. Its reset refuses under the mark of a restore, so replace that restore \
             with an archive whose serial witness holds no row of {apex}, with \
             --replace-unfinished. Where none is at hand, {EMPTY_ROOT}"
        )),
        _ => None,
    }
}

/// The refusal of a state file that a restore cannot replace under the mark of a restore, chosen
/// by the type of its error: a part of the query log of this node that does not read and that a
/// start would salvage. No start runs under the mark, so the words name an archive that places the
/// query log, with the flag, or the separate empty state root. `None` for any other error.
pub(super) fn state_file_under_a_mark(error: &state::state_file::StateFileError) -> Option<String> {
    match error {
        state::state_file::StateFileError::KeptQueryLogDamaged {
            path,
            problem,
            salvaged: true,
        } => Some(format!(
            "{}: the part query_log does not read: {problem}. A restore keeps the part query_log \
             of this node and never makes it empty, and no start runs under the mark of a \
             restore to salvage it, so replace that restore with an archive that places the query \
             log, with --replace-unfinished. Where none is at hand, {EMPTY_ROOT}",
            path.display()
        )),
        _ => None,
    }
}

/// The refusal of a journal here that a restore cannot hold to the serial witness after it, under
/// the mark of a restore: the ways of a node with no such mark go through a start, a statement of
/// the freeze, or a primary made with the server running, and none of them runs under the mark. The
/// thaw with the server stopped does, where the zone is frozen whole.
pub(super) fn frozen_under_a_mark(
    refusal: &config::FrozenPastRestore,
    manager: Option<&config::ConfigManager>,
) -> String {
    use config::FrozenPastRestore;
    let zone = refusal.zone();
    // A zone that runs as a stub, or that no revision here holds, takes no thaw: the words of the
    // refusal for it are its own, not those of a primary.
    let thawed = refusal.line_for(manager) == refusal.to_string();
    let other = format!(
        "replace that restore with an archive that does not hold zone {zone}, with \
         --replace-unfinished. Where none is at hand, {EMPTY_ROOT}"
    );
    match refusal {
        FrozenPastRestore::PastReach {
            apex,
            head,
            serial,
            damaged: false,
            ..
        } if thawed => format!(
            "zone {zone} is frozen at serial {head} by its journal here, and the serial witness \
             holds serial {serial} for {apex} after this restore, too far past it for a thaw to \
             move past it in one step. With the server stopped, thaw the zone first with tadoru \
             zone thaw {zone}, which runs under the mark of a restore, then run this again. Else \
             {other}"
        ),
        FrozenPastRestore::PastReach {
            apex,
            head,
            serial,
            damaged: false,
            ..
        } => format!(
            "zone {zone} is frozen at serial {head} by its journal here, and the serial witness \
             holds serial {serial} for {apex} after this restore, too far past it for a thaw to \
             move past it in one step. Zone {zone} is no primary zone of the running revision, so \
             no thaw takes it here: {other}"
        ),
        FrozenPastRestore::PastReach {
            apex, head, serial, ..
        } => format!(
            "zone {zone} is frozen at serial {head} by its journal here, before a damaged frame, \
             and the serial witness holds serial {serial} for {apex} after this restore, too far \
             past it for a thaw to move past it in one step. The way out of that frame needs a \
             statement of the freeze and a run of the server, which do not run under the mark of \
             a restore, so {other}"
        ),
        FrozenPastRestore::Unread { apex, why, .. } => format!(
            "the journal of zone {zone} here does not say whether the zone is frozen ({why}), so \
             this restore cannot hold it to the serial that the serial witness holds for {apex} \
             after it. The way out needs a statement of the freeze, which does not run under the \
             mark of a restore, so {other}"
        ),
    }
}

/// The mark of the restore that the run replaces, as the run read it before its claim.
pub(super) struct Over {
    mark: Mark,
    /// The bytes of that mark, which the read under the claim must find again.
    bytes: Vec<u8>,
    /// The fingerprint of the archive of this run, as the look before the claim read its head:
    /// the stage must read the same manifest.
    this: String,
}

impl Over {
    /// The fingerprint of the archive of the restore that the run replaces.
    pub(super) fn fingerprint(&self) -> &str {
        self.mark.fingerprint()
    }

    /// The archive of that restore for a person: the path that its mark names, else its
    /// fingerprint.
    fn shown(&self) -> String {
        match self.mark.hint() {
            Some(hint) => hint.display().to_string(),
            None => format!("the archive {}", self.fingerprint()),
        }
    }
}

/// The refusal of a check before the claim, which changed nothing.
fn refused(why: &str) -> String {
    match why.contains("Nothing was") {
        true => format!("this restore is refused: {why}"),
        false => format!("this restore is refused: {why}. Nothing was changed."),
    }
}

/// Before the claim and before any write: the mark of the restore that the run replaces, read
/// through the state root opened with no link followed and watched for a move. No mark, a mark of
/// this archive, a state root that came after the watch was to begin, and a state root of the
/// layout of an older build refuse. The archive of the mark joins `inputs`, so
/// the search of the roots refuses each copy of it that lies there.
pub(super) fn before_the_claim(
    roots: &Roots,
    watch: Option<&Rc<RootWatch>>,
    inputs: &mut Inputs,
) -> Result<Over, String> {
    let none = "no restore stands unfinished here, so there is none for this run to replace. \
                Look at the roots that this command names, and find out whether the restore that \
                you meant to replace finished. Only where you mean to replace the installation \
                here, preview a restore with tadoru restore <archive>, without \
                --replace-unfinished and without --yes";
    match std::fs::symlink_metadata(&roots.state.path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(refused(none)),
        Err(error) => {
            return Err(refused(&format!(
                "the state root {} cannot be looked at: {error}, so this run cannot read the mark \
                 of a restore there. Make the path readable for this user, and run this again",
                roots.state.path.display()
            )));
        }
    }
    let pinned = match watch {
        Some(watch) => PinnedRoot::open_watched(watch),
        None => PinnedRoot::open(&roots.state.path),
    }
    .map_err(|error| refused(&error.to_string()))?;
    if watch.is_none() {
        return Err(refused(&format!(
            "the state root {} came to its path while this run started, so no watch of it runs. \
             Make sure that the right directory is there, and run this again",
            roots.state.path.display()
        )));
    }
    let Some((mark, bytes)) =
        Mark::read_with_bytes(&pinned).map_err(|error| refused(&error.to_string()))?
    else {
        return Err(refused(none));
    };
    let this = inputs
        .archive()
        .fingerprint()
        .map_err(|error| refused(&format!("the head of the archive does not read: {error}")))?;
    if mark.fingerprint() == this {
        return Err(refused(
            "the unfinished restore here is of this archive, so there is no restore of another \
             archive to replace. Run it again without --replace-unfinished to finish it",
        ));
    }
    if let Some(name) =
        state::older_build::layout_left(&pinned).map_err(|error| refused(&error.to_string()))?
    {
        return Err(refused(&format!(
            "this state root holds {name}, a store of a build before the state file, so a run \
             cannot replace its restore. Instead, {EMPTY_ROOT}"
        )));
    }
    inputs.with_the_archive_of(&mark).map_err(|error| {
        refused(&format!(
            "{error}. Put back a copy of the mark if you have one. Else {EMPTY_ROOT}"
        ))
    })?;
    Ok(Over { mark, bytes, this })
}

/// The stage of a run that replaces a restore must have read the manifest that the look before the
/// claim read, so the archive that the run decided on is the one that it puts in place. An archive
/// written over in place between the two refuses, with nothing replaced.
pub(super) fn staged_as_read(staged: &Staged, over: &Over) -> Result<(), String> {
    match state::backup::fingerprint(&staged.manifest) == over.this {
        true => Ok(()),
        false => Err(format!(
            "this restore is refused: the archive changed while this run waited for the claim: \
             the manifest that the stage read is not the one that this run read first. Keep the \
             archive as it is while a restore runs, and run this again. {TAKEOVER_STAYS}"
        )),
    }
}

/// Under the claim: the mark must hold every byte that the run read before it, else the run stops.
/// Gives back the mark of this read, which the rest of the run goes by.
pub(super) fn under_the_claim(pinned: &PinnedRoot, over: &Over) -> Result<Mark, String> {
    let again = Mark::read_with_bytes(pinned)
        .map_err(|error| format!("this restore is refused: {error}. {TAKEOVER_STAYS}"))?;
    match again {
        Some((mark, bytes)) if bytes == over.bytes => Ok(mark),
        _ => Err(String::from(
            "this restore is refused: the mark of the unfinished restore changed while this run \
             waited for the claim, so this run stops. Nothing was replaced. Look at the mark again, \
             and run this again where it still names a restore of another archive.",
        )),
    }
}

/// The refusals of a run that replaces the restore of another archive, once its archive is
/// staged: a file that the run leaves sealed, an archive with no accounts or no ledger, a directory
/// of the secrets where an entry of the node would stay, and the marker of a publication of a
/// third archive. Gives back the marker that the run read, which its finish must find again.
pub(super) fn checked(
    pinned: &PinnedRoot,
    staged: &Staged,
    over: &Over,
) -> Result<Option<state::publish::Marker>, String> {
    let refused = |why: String| format!("this restore is refused: {why}. {TAKEOVER_STAYS}");
    if let Some(first) = staged.sealed.first() {
        return Err(refused(format!(
            "a restore of another archive can only be replaced by an archive that this run opens \
             whole, and this run leaves {} files of this archive sealed, such as {}. Give the \
             passphrase file of this archive",
            staged.sealed.len(),
            first.display()
        )));
    }
    let missing = match (
        staged.accounts().is_none(),
        super::restore::carries_ledger(&staged.manifest),
    ) {
        (true, _) => Some("the accounts"),
        (false, false) => Some("the ledger"),
        (false, true) => None,
    };
    if let Some(what) = missing {
        return Err(refused(format!(
            "this archive carries no part with {what}, and the restore of {} may have replaced \
             them here, so they would stay beside the files of this archive. Use an archive of \
             tadoru backup of this build, which carries both",
            over.shown()
        )));
    }
    let left = state::backup::takeover::secrets_left(staged, pinned)
        .map_err(|error| refused(error.to_string()))?;
    if !left.is_empty() {
        return Err(refused(secrets_left_said(&left, &over.shown())));
    }
    let marker = state::publish::pending_in(pinned.descriptor(), pinned.path())
        .map_err(|error| refused(error.to_string()))?;
    if let Some(state::publish::Kind::Restore(marked)) =
        marker.as_ref().map(state::publish::Marker::kind)
        && marked.fingerprint != over.fingerprint()
    {
        return Err(unfinished_refusal(
            &state::publish::PublishError::ThirdArchive {
                marker: pinned.path().join(state::publish::MARKER),
                marked: marked.fingerprint.clone(),
                over: over.fingerprint().to_owned(),
            },
        ));
    }
    Ok(marker)
}

/// The refusal over the marker of a restore with its new file and no mark, with the one way out. A
/// run with `--yes` removed the leftovers before it came to the marker, so the words say so.
pub(super) fn no_mark_refusal(error: &state::publish::PublishError) -> String {
    format!(
        "this restore is refused: {error}, and this run removed at most what an earlier restore \
         left behind: its staging folders, its temporary files, and its old list of redactions \
         beside the mark. Instead, {EMPTY_ROOT}. Keep the state root here until the new node runs"
    )
}

/// The refusal of the finish of a publication by a run that replaces the restore of another
/// archive, with what to do next.
pub(super) fn unfinished_refusal(error: &state::publish::PublishError) -> String {
    use state::publish::PublishError;
    match error {
        PublishError::Changed { .. } => format!(
            "this restore is refused: {error}. Nothing was replaced. Run this again, so that it \
             reads the marker that stands now."
        ),
        PublishError::ThirdArchive { .. } => format!(
            "this restore is refused: {error}. The state root may hold parts of three restores, so \
             {EMPTY_ROOT}."
        ),
        _ => format!(
            "this restore is refused: {error}. Nothing of this archive was placed. The mark of the \
             unfinished restore of another archive stays, so the server does not start until a \
             restore here finishes. Run this again."
        ),
    }
}

/// Why a run that replaces the restore of `other` stops at `left`, the entries of the secrets that
/// would stay beside the files of its archive. The words name only these, and never `secrets/` as a
/// whole: the keys of the signed zones are there, and a move of them stops the signing.
fn secrets_left_said(left: &[std::path::PathBuf], other: &str) -> String {
    let (it, holds) = match left.len() {
        1 => ("it", "is or holds a file"),
        _ => ("them", "are or hold files"),
    };
    let named = left
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{named} {holds} that the restore of {other} may have put there, and this archive does not \
         replace {it}, so {it2} would stay beside its files. Move {it} out of the state root with \
         the server stopped, and move nothing else: the keys of the signed zones in secrets/dnssec \
         must stay in place. Keep {it} until the restore checks out, and run this again",
        it2 = if left.len() == 1 { "it" } else { "they" },
    )
}
