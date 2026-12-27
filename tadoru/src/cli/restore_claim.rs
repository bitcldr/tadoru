//! What `tadoru restore` holds from its start to its return: the state root, its claim and the lock
//! of the accounts, with the checks of the setup that come with them.

use super::restore::{accounts_lock, restore_step};
use super::restore_lines::{MARK_STAYS, ROOTS_STAY, mark_stays, names_of, reported};
use super::restore_watch::Watching;
use super::{Owner, PathBuf, RESTORE_WAY_OUT, Roots, claim_or_make};
use state::backup::Unsupported;
use state::backup::inputs::{Inputs, StartRefused};

/// What a restore holds from its claim until it returns: the state root, held open, the lock of
/// the accounts, and the claim of the state root. They drop in this order, the order of the fields.
pub(super) struct Claimed {
    /// The roots of the run, with the real path of the state root, which the watch gave.
    pub(super) roots: Roots,
    /// The state root, held open with no link followed. The mark, the preflight, the sweep and the
    /// restored files go through it.
    pub(super) pinned: state::backup::PinnedRoot,
    /// The hold of the accounts, which the finish of a publication and the publication of the
    /// build take.
    pub(super) accounts: state::auth_lock::AuthLock,
    /// The claim, which the key files of the signed zones hold too.
    pub(super) claim: std::sync::Arc<Owner>,
}

/// The setup that a restore supports, checked on the pinned state root and the config root. Its
/// refusal says that nothing was `done`, or, where `done` is "replaced" and the mark of a run
/// stands, that the mark stays, with the words for the archive of `staged` ([`mark_stays`]).
pub(super) fn setup_checked(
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
/// not, or over a `secrets/node/` that does not list. With `again`, the caller asks a second time
/// after its repair of the directories, so one that does not list under the mark of a restore passes.
pub(super) fn stage_checked(pinned: &state::backup::PinnedRoot, again: bool) -> Result<(), String> {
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
        Err(_) if again && state::backup::unfinished(pinned.path()) => Ok(()),
        Err(error) => Err(format!(
            "this restore is refused: secrets/node does not list, so whether a staged password is \
             there is not known: {error}. {ROOTS_STAY}"
        )),
    }
}

/// `roots` with the real path of the state root that `watched` watches.
pub(super) fn rooted(roots: &Roots, watched: &super::watched::Watched) -> Roots {
    let mut roots = roots.clone();
    roots.state.path = watched.watch().path().to_path_buf();
    roots
}

/// Warn, in a run again, of each state file that an earlier restore moved aside where no state file
/// stands: one can hold the accounts and the serial witness of the node, and the build takes
/// nothing from it. A name aside does not tell which is the newest.
pub(super) fn aside_warned(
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
pub(super) fn claimed(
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
    let claim = std::sync::Arc::new(claim_or_make(&roots, RESTORE_WAY_OUT)?);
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
        claim,
    })
}

/// A line for each directory of a root where the search for the inputs of the run could not look.
pub(super) fn passed_over_said(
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
