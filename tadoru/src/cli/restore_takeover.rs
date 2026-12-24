//! A run that replaces the unfinished restore of another archive: what it reads of that restore
//! before its claim, the second read of the mark under the claim, and the refusals before anything
//! of it is replaced. Each refusal says what to do next.

use state::backup::inputs::Inputs;
use state::backup::{Mark, PinnedRoot, Staged};

use super::Roots;

/// What a refusal of a run that replaces the restore of another archive says of the node, after
/// its claim and before its own mark: that mark stays, and what it keeps from running.
pub(super) const TAKEOVER_STAYS: &str = "Nothing was replaced. The mark of the unfinished restore \
                                         of another archive stays, so the server does not start, \
                                         and `tadoru secret set` refuses, until a restore here \
                                         finishes.";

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
/// through the state root opened with no link followed. No mark, a mark of this archive, and a
/// state root of the layout of an older build refuse. The archive of the mark joins `inputs`, so
/// the search of the roots refuses each copy of it that lies there.
pub(super) fn before_the_claim(roots: &Roots, inputs: &mut Inputs) -> Result<Over, String> {
    let none = "no restore stands unfinished here, so there is none for this run to replace. \
                Restore this archive as a first run";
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
    let pinned =
        PinnedRoot::open(&roots.state.path).map_err(|error| refused(&error.to_string()))?;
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
             archive to replace. Run the restore of this archive again to finish it",
        ));
    }
    if let Some(name) =
        state::older_build::layout_left(&pinned).map_err(|error| refused(&error.to_string()))?
    {
        return Err(refused(&format!(
            "this state root holds {name}, a store of a build before the state file, so a run \
             cannot replace its restore. Move the state root aside with the server stopped, keep \
             it, make an empty one, and restore this archive into it"
        )));
    }
    inputs.with_the_archive_of(&mark).map_err(|error| {
        refused(&format!(
            "{error}. Put back a copy of the mark if you have one, else move the state root aside \
             with the server stopped, make an empty one, and restore this archive into it"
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
    if let Some(directory) = state::backup::takeover::secrets_left(staged, pinned)
        .map_err(|error| refused(error.to_string()))?
    {
        return Err(refused(format!(
            "{} holds files that the restore of {} may have put there, and this archive does not \
             replace them, so they would stay beside its files. Move {} out of the state root with \
             the server stopped, keep it until the restore checks out, and run this again",
            directory.display(),
            over.shown(),
            directory.display()
        )));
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
             keep the server stopped, move the state root aside and keep it, make an empty one, \
             and restore this archive into it."
        ),
        _ => format!(
            "this restore is refused: {error}. Nothing of this archive was placed. The mark of the \
             unfinished restore of another archive stays, so the server does not start until a \
             restore here finishes. Run this again."
        ),
    }
}
