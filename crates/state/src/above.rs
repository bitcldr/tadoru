//! The walk from an open folder up to `/`, which tells whether the folder is one of a set or lies
//! in one of them.
//!
//! The folders are compared by what they are and not by their paths, so a link, a second spelling
//! of a path or a change of a path after the open hides none of them.

use std::io::{Error, ErrorKind};
use std::os::fd::{AsFd, BorrowedFd};
use std::path::PathBuf;

use rustix::fs::{AtFlags, CWD};
use rustix::io::Errno;
use sqlite_base::open::identity_of;

/// A device and an inode, which name one folder.
type Identity = (u64, u64);

/// The most folders that the walk looks at. The path of a step stays below the limit of a path.
const MOST: usize = 1024;

/// The place in `roots` of the first folder that `folder` is or lies in, from the bottom up.
///
/// The walk ends only at `/`, and it goes from a mount to the folder that it is mounted on. So a
/// bind mount of a root is found, and a bind mount of a folder inside a root is not.
///
/// # Errors
///
/// A walk that does not reach `/`, since a root can be above the folder where it stopped. The words
/// name that folder.
pub(crate) fn first_of(folder: impl AsFd, roots: &[Identity]) -> Result<Option<usize>, Error> {
    let folder = folder.as_fd();
    let top = identity_of(&rustix::fs::statat(CWD, "/", AtFlags::empty())?);
    let mut step = PathBuf::from(".");
    let seen = (0..MOST).map(|_| {
        let here = rustix::fs::statat(folder, &step, AtFlags::empty());
        step.push("..");
        here.map(|stat| identity_of(&stat))
    });
    climbed(seen, top, roots).map_err(|(steps, errno)| {
        // The look at a folder passes the one below it.
        let at = shown(folder, steps.saturating_sub(1));
        match errno {
            Some(errno) => {
                let error = Error::from(errno);
                Error::new(
                    error.kind(),
                    format!("{at} does not let this user look above it: {error}"),
                )
            }
            None => Error::new(
                ErrorKind::InvalidData,
                format!("the folders above {at} do not lead to / in {MOST} steps"),
            ),
        }
    })
}

/// The walk of [`first_of`] over the identities `seen`, from the bottom up, where `/` is `top`. Two
/// equal ones after each other are no end: a folder that is mounted by bind on a folder inside it
/// gives them. The error is the number of the look that failed, or the end of `seen` before `top`.
fn climbed(
    seen: impl Iterator<Item = Result<Identity, Errno>>,
    top: Identity,
    roots: &[Identity],
) -> Result<Option<usize>, (usize, Option<Errno>)> {
    for (steps, here) in seen.enumerate() {
        let here = here.map_err(|errno| (steps, Some(errno)))?;
        let found = roots.iter().position(|root| *root == here);
        if found.is_some() || here == top {
            return Ok(found);
        }
    }
    Err((0, None))
}

/// The words for the folder `up` steps above `folder`: its path where the system gives the path of
/// an open folder.
fn shown(folder: BorrowedFd<'_>, up: usize) -> String {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        let link = format!("/proc/self/fd/{}", folder.as_raw_fd());
        if let Ok(path) = std::fs::read_link(link)
            && let Some(at) = path.ancestors().nth(up)
        {
            return at.display().to_string();
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = folder;
    match up {
        0 => String::from("the folder itself"),
        up => format!("the folder {up} steps above it"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const TOP: Identity = (1, 1);
    const STATE: Identity = (1, 2);
    const PKI: Identity = (1, 3);

    /// The walk goes on past two equal folders that are not `/`, as where `state/pki` is mounted by
    /// bind on `state/pki/inner`, and finds the root above them. It ends at `/`, and a walk that
    /// fails or ends before `/` gives no answer. Breaks: end at two equal folders; take the end of
    /// the steps for `/`.
    #[test]
    fn the_walk_ends_at_the_top_alone() {
        let climb = |seen: &[Result<Identity, Errno>]| climbed(seen.iter().copied(), TOP, &[STATE]);
        assert_eq!(climb(&[Ok(PKI), Ok(PKI), Ok(STATE), Ok(TOP)]), Ok(Some(0)));
        assert_eq!(climb(&[Ok(PKI), Ok(PKI), Ok(TOP), Ok(STATE)]), Ok(None));
        assert_eq!(climb(&[Ok(STATE), Err(Errno::ACCESS)]), Ok(Some(0)));
        assert_eq!(
            climb(&[Ok(PKI), Err(Errno::ACCESS), Ok(STATE)]),
            Err((1, Some(Errno::ACCESS)))
        );
        assert_eq!(climb(&[Ok(PKI); MOST]), Err((0, None)));
    }

    /// `/` as a root is found, and it is above every folder.
    #[test]
    fn the_top_is_above_every_folder() {
        let dir = tempfile::tempdir().unwrap();
        let folder = std::fs::File::open(dir.path()).unwrap();
        let top = identity_of(&rustix::fs::stat("/").unwrap());
        assert_eq!(first_of(&folder, &[STATE, top]).unwrap(), Some(1));
        assert_eq!(first_of(&folder, &[]).unwrap(), None);
    }
}
