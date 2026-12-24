//! The helpers of the tests of the backup of the tree: a row, the holds of a backup on real locks,
//! a copy with a hook at its points, the restore of an archive into a new state root, and the
//! checks of the seals of an archive against its segments.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{FlockOperation, Mode, OFlags};

use super::{Copied, CopyError, CutHold, HOOK, Point, ROLLUPS_LOCK, TREE, copy_tree, hold_cut};
use crate::durable::Tree;
use crate::frame::{Client, Row, Seal};
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::rollup::Months;
use crate::{Kind, PolicyState, Source};

/// The name of the lock in place of `prune.lock` in the state root of a test.
pub(crate) const PRUNE_LOCK: &str = "prune.lock";

/// A question of the cache at `at`, for `name`, from the client `10.0.0.<client>`.
pub(crate) fn row(at: i64, name: &'static str, client: u8) -> Row<'static> {
    Row {
        id: 0,
        at,
        elapsed_us: 1_000,
        qtype: 1,
        rcode: 0,
        answers: 1,
        source: Source::Cache,
        dnssec: None,
        policy: PolicyState::Applied,
        block_origin: None,
        kind: Kind::Query,
        authoritative: None,
        extended_errors: None,
        transport: Some(tadoru_core::Transport::Udp),
        name: Some(name),
        client: Some(Client {
            address: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, client))),
            name: None,
            group: None,
        }),
        via: None,
        upstream: None,
        block_list: None,
        block_rule: None,
        block_name: None,
        chain: None,
        path: None,
        block_group: None,
    }
}

/// Wait until nothing holds the lock file at `path`.
///
/// The kernel keeps a `flock` until the last copy of its open file closes. A child process that
/// another test starts has a copy of each open file until it runs its program. So a lock that a test
/// let go can stay held for that moment, and a take with no wait then finds it busy. This takes the
/// lock and lets it go with an unlock, which a copy cannot hold back.
///
/// Call it only where no hold of the lock is alive: it waits for such a hold too, and then panics.
///
/// # Panics
///
/// Where the lock stays held for 30 seconds, or does not lock for another reason.
pub(crate) fn await_free(path: &Path) {
    let Ok(file) = std::fs::File::open(path) else {
        return;
    };
    let started = std::time::Instant::now();
    while let Err(error) = file.try_lock() {
        assert!(
            matches!(error, std::fs::TryLockError::WouldBlock),
            "{}: {error}",
            path.display()
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "{} stays held",
            path.display()
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    file.unlock().unwrap();
}

/// A lock file of a test, taken by `flock` as the server and a backup take theirs.
#[derive(Debug, Clone)]
pub(crate) struct LockFile(pub(crate) PathBuf);

impl LockFile {
    fn opened(&self) -> OwnedFd {
        rustix::fs::open(
            &self.0,
            OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .unwrap()
    }

    /// The lock held shared with a wait, as a backup holds `prune.lock`.
    pub(crate) fn shared(&self) -> OwnedFd {
        let file = self.opened();
        rustix::fs::flock(&file, FlockOperation::LockShared).unwrap();
        file
    }

    /// The lock held exclusive with no wait, as the writer tries `prune.lock`: none where another
    /// holds it.
    pub(crate) fn try_exclusive(&self) -> Option<OwnedFd> {
        let file = self.opened();
        rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive)
            .is_ok()
            .then_some(file)
    }
}

impl KeepBackupsOut for LockFile {
    fn try_hold(&self) -> Result<Option<Hold>, crate::StoreError> {
        Ok(self.try_exclusive().map(|file| Box::new(file) as Hold))
    }
}

/// The lock in place of `prune.lock` of the state root `root`.
pub(crate) fn prune_lock(root: &Path) -> LockFile {
    LockFile(root.join(PRUNE_LOCK))
}

/// The keep out of a tree on the real lock of `root`.
pub(crate) fn keep_out(root: &Path) -> Arc<dyn KeepBackupsOut> {
    Arc::new(prune_lock(root))
}

/// The exclusive hold of `rollups.lock` of the tree of `root`, as a backup holds it for its cut.
pub(crate) fn hold_months(root: &Path) -> super::CutLock {
    let tree = root.join(TREE);
    super::make_lock(&tree).unwrap();
    hold_cut(&tree)
        .unwrap()
        .expect("the lock of the month files")
}

/// A copy of the tree of `root` into a new staging folder, with the holds of a backup on the real
/// locks, and `hook` at each point of the copy.
pub(crate) fn backup_with(
    root: &Path,
    hook: impl FnMut(Point<'_>) + 'static,
) -> (tempfile::TempDir, Result<Copied, CopyError>) {
    let staging = tempfile::tempdir().unwrap();
    HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    let lock = prune_lock(root);
    let copied = copy_tree(
        root,
        staging.path(),
        move || Ok(lock.shared()),
        |tree| Ok(hold_cut(tree)?.map(|lock| Box::new(lock) as Box<dyn CutHold>)),
    );
    HOOK.with(|slot| *slot.borrow_mut() = None);
    (staging, copied)
}

/// [`backup_with`] with no hook.
pub(crate) fn backup(root: &Path) -> (tempfile::TempDir, Copied) {
    let (staging, copied) = backup_with(root, |_| {});
    (staging, copied.unwrap())
}

/// A new state root that holds the staged tree of `staging`, as a restore puts it in place.
pub(crate) fn restored(staging: &Path) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    copy_dir(&staging.join(TREE), &root.path().join(TREE));
    root
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// The month files of the tree of `root`, read.
pub(crate) fn months(root: &Path) -> Months {
    let keep_out: Arc<dyn KeepBackupsOut> = Arc::new(|| Ok(Some(Box::new(()) as Hold)));
    let tree = Tree::make(root, TREE, keep_out).unwrap();
    Months::read(&tree).unwrap()
}

/// Every seal of the month files of the tree of `root`.
pub(crate) fn seals(root: &Path) -> Vec<Seal> {
    months(root).seals().into_iter().cloned().collect()
}

/// Each place of a frame in the segments of the tree of `root`: the number in the head of its
/// segment, and its own number.
pub(crate) fn frame_places(root: &Path) -> Vec<(u64, u32)> {
    let mut places = Vec::new();
    for (_, frames) in crate::flow::testing::frames(&root.join(TREE)) {
        let Some((_, segment)) = frames.first().and_then(|frame| frame.head) else {
            continue;
        };
        places.extend(frames.iter().map(|frame| (segment, frame.number)));
    }
    places
}

/// Each seal of the tree of `root` that covers a frame that its segments do not hold.
pub(crate) fn seals_past_frames(root: &Path) -> Vec<Seal> {
    let places = frame_places(root);
    seals(root)
        .into_iter()
        .filter(|seal| {
            seal.covers
                .is_some_and(|at| !places.contains(&(at.segment, at.frame)))
        })
        .collect()
}

/// The bytes of the file at `path` below the tree of `root`.
pub(crate) fn bytes_of(root: &Path, path: &str) -> Vec<u8> {
    std::fs::read(root.join(TREE).join(path)).unwrap()
}

/// The path of `rollups.lock` of the tree of `root`.
pub(crate) fn lock_path(root: &Path) -> PathBuf {
    root.join(TREE).join(ROLLUPS_LOCK)
}
