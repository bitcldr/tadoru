//! The double of the disk for the tests: a recorder that sees each op of the layer on its way to
//! the disk.
//!
//! A test attaches a [`Recorder`] to a folder, its base. Each [`Tree`](super::Tree) that opens at
//! the base or below it then sends each op through the recorder. The op still goes to the real
//! disk, so the files are real. The recorder also:
//!
//! - records each op as a line that a test compares with a list written by hand, and as an event
//!   of the model, from which [`Recorder::each_image`] builds the crash images;
//! - holds the disk still while a test holds [`Recorder::hold`];
//! - fails one op, or stops it as a process that was cut before it would, where a test asks.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use rustix::fs::AtFlags;
use rustix::io::Errno;

use super::images::{self, Entry, Event, Id, Image, Model, Node};
use super::{At, Done, Op, Step, perform};

/// The longest that a held op waits, so a test that forgets its hold cannot hang.
const HOLD_LIMIT: Duration = Duration::from_secs(120);

static RECORDERS: Mutex<Vec<(PathBuf, Weak<Recorder>)>> = Mutex::new(Vec::new());

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The recorder of a tree, where a test attached one.
#[derive(Clone)]
pub(super) struct Hooks {
    recorder: Option<Arc<Recorder>>,
}

impl Hooks {
    /// The recorder whose base holds `root`, the nearest one where there are many.
    pub(super) fn of(root: &Path) -> Self {
        let mut recorders = lock(&RECORDERS);
        recorders.retain(|(_, recorder)| recorder.strong_count() > 0);
        let recorder = recorders
            .iter()
            .filter(|(base, _)| root.starts_with(base))
            .max_by_key(|(base, _)| base.components().count())
            .and_then(|(_, recorder)| recorder.upgrade());
        Self { recorder }
    }

    pub(super) fn run(&self, op: Op<'_>) -> io::Result<Done> {
        match &self.recorder {
            Some(recorder) => recorder.run(op),
            None => perform(op),
        }
    }

    /// The release of the kernel, or the one that a test gives.
    pub(super) fn kernel_release(&self) -> Option<String> {
        match self
            .recorder
            .as_ref()
            .map(|recorder| lock(&recorder.release).clone())
        {
            Some(Some(release)) => Some(release),
            _ => super::kernel_release(),
        }
    }

    /// Whether a make syncs folder by folder, as on a system with no `syncfs`.
    pub(super) fn walks_folders(&self) -> bool {
        self.recorder
            .as_ref()
            .is_some_and(|recorder| recorder.walk.load(std::sync::atomic::Ordering::Acquire))
    }
}

/// What a fault does to the op that it meets.
#[derive(Clone, Copy, Debug)]
enum Does {
    /// The op fails with this error and changes nothing. A sync that fails this way leaves the
    /// writes before it in doubt.
    Fail(Errno),
    /// The op never runs, as where the process was cut before it. It changes nothing, and the
    /// recorder sees no op.
    Stop,
    /// A write writes this many bytes, and the next write of the file fails with `ENOSPC`.
    Short(usize),
    /// The op runs as it would with no fault: a fault after it in the list then meets a later op.
    Pass,
}

struct Fault {
    step: Step,
    path: String,
    does: Does,
}

struct State {
    baseline: Model,
    live: Model,
    ids: HashMap<(u64, u64), Id>,
    events: Vec<(String, Event)>,
    faults: Vec<Fault>,
}

struct Gate {
    held: bool,
    waiting: usize,
}

/// The double of the disk under one base folder.
pub(crate) struct Recorder {
    base: PathBuf,
    state: Mutex<State>,
    gate: Mutex<Gate>,
    turned: Condvar,
    /// A make syncs folder by folder, as on a system with no `syncfs`.
    walk: std::sync::atomic::AtomicBool,
    /// The release of the kernel that a test gives in place of the running one.
    release: Mutex<Option<String>>,
    /// What a test runs after each op that the recorder passed on, with no lock of the recorder
    /// held, such as a measure of the disk.
    after: Mutex<Option<AfterOp>>,
}

/// A check that runs after each op.
type AfterOp = Arc<dyn Fn() + Send + Sync>;

/// The disk held still until this drops.
pub(crate) struct Still(Arc<Recorder>);

/// A test that ends forgets the stops of its roots, so a later folder that takes the same inode
/// does not find one.
impl Drop for Recorder {
    fn drop(&mut self) {
        if self.base.exists() {
            self.restart();
        }
    }
}

impl Drop for Still {
    fn drop(&mut self) {
        lock(&self.0.gate).held = false;
        self.0.turned.notify_all();
    }
}

/// The key of a real inode.
fn key(stat: &rustix::fs::Stat) -> (u64, u64) {
    #[allow(clippy::useless_conversion, reason = "the types differ by platform")]
    (u64::from(stat.st_dev), u64::from(stat.st_ino))
}

/// Read the tree under `base` into a model, with the key of each inode.
fn read(base: &Path) -> (Model, HashMap<(u64, u64), Id>) {
    let mut model = Model::new();
    let mut ids = HashMap::new();
    let meta = std::fs::symlink_metadata(base).unwrap();
    ids.insert((meta.dev(), meta.ino()), 0);
    let mut stack = vec![(base.to_path_buf(), 0)];
    while let Some((dir, parent)) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap())
            .collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let meta = std::fs::symlink_metadata(entry.path()).unwrap();
            let name = entry.file_name().into_string().unwrap();
            // A second name of one file, as a link of a set aside that a cut left.
            if let Some(id) = ids.get(&(meta.dev(), meta.ino())) {
                model.link(parent, &name, *id);
                continue;
            }
            let node = match (meta.is_dir(), meta.is_file()) {
                (true, _) => Node::Folder(BTreeMap::new()),
                (false, true) => Node::File(std::fs::read(entry.path()).unwrap().into()),
                (false, false) => continue,
            };
            let id = model.fresh(node);
            model.link(parent, &name, id);
            ids.insert((meta.dev(), meta.ino()), id);
            if meta.is_dir() {
                stack.push((entry.path(), id));
            }
        }
    }
    (model, ids)
}

impl State {
    /// The id of the inode of `fd`. An inode that the recorder has not seen gets a new id that no
    /// name leads to.
    fn id_of(&mut self, fd: BorrowedFd<'_>) -> Id {
        let stat = rustix::fs::fstat(fd).unwrap();
        self.known(&stat)
    }

    fn known(&mut self, stat: &rustix::fs::Stat) -> Id {
        let key = key(stat);
        if let Some(id) = self.ids.get(&key) {
            return *id;
        }
        let id = self.live.fresh(Node::File(Vec::new().into()));
        self.ids.insert(key, id);
        id
    }

    /// The path of the inode of `fd` below the base, as the live tree names it.
    fn path(&mut self, fd: BorrowedFd<'_>) -> String {
        let id = self.id_of(fd);
        self.live
            .path_of(id)
            .unwrap_or_else(|| String::from("(no name)"))
    }

    fn named(&mut self, At(parent, name): At<'_>) -> String {
        match self.path(parent).as_str() {
            "." => name.to_owned(),
            above => format!("{above}/{name}"),
        }
    }

    /// The path that a fault of the op matches: the path that it makes, removes, opens or moves.
    fn target(&mut self, op: &Op<'_>) -> String {
        match *op {
            Op::MakeFolder(at)
            | Op::Create(at)
            | Op::Open(at)
            | Op::Unlink(at)
            | Op::RemoveFolder(at)
            | Op::Rename(at, ..)
            | Op::Link(at, _) => self.named(at),
            Op::Write(file, ..)
            | Op::SyncData(file)
            | Op::Sync(file)
            | Op::SyncAll(file)
            | Op::Cut(file, _)
            | Op::Allocate(file, ..) => self.path(file),
        }
    }

    fn push(&mut self, line: String, event: Event) {
        self.live.apply(&event, &images::Choice::Kept);
        self.events.push((line, event));
    }

    /// A new inode at `at`, made by the op that just ran.
    fn made(&mut self, At(parent, name): At<'_>, node: Node) -> (Id, String, Id) {
        let above = self.id_of(parent);
        let stat = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).unwrap();
        let id = self.live.fresh(node);
        self.ids.insert(key(&stat), id);
        (above, name.to_owned(), id)
    }

    fn name(&mut self, At(parent, name): At<'_>) -> (Id, String) {
        (self.id_of(parent), name.to_owned())
    }

    /// Record the op that ran and ended well.
    fn record(&mut self, op: &Op<'_>, done: &Done, target: String) {
        let (line, event) = match *op {
            Op::MakeFolder(at) => {
                let (parent, name, id) = self.made(at, Node::Folder(BTreeMap::new()));
                (
                    format!("mkdir {target}"),
                    Event::MakeFolder { parent, name, id },
                )
            }
            Op::Create(at) => {
                let (parent, name, id) = self.made(at, Node::File(Vec::new().into()));
                (
                    format!("create {target}"),
                    Event::Create { parent, name, id },
                )
            }
            Op::Open(_) => (format!("open {target}"), Event::Seen),
            Op::Write(file, at, bytes) => {
                let wrote = match done {
                    Done::Wrote(n) => *n,
                    Done::Nothing | Done::File(_) => 0,
                };
                let (id, bytes) = (self.id_of(file), bytes[..wrote].to_vec());
                (
                    format!("write {target} {at}+{wrote}"),
                    Event::Write { id, at, bytes },
                )
            }
            Op::SyncData(file) => {
                let id = self.id_of(file);
                (format!("fdatasync {target}"), Event::Sync { id, ok: true })
            }
            Op::Sync(file) => {
                let id = self.id_of(file);
                (format!("fsync {target}"), Event::Sync { id, ok: true })
            }
            Op::SyncAll(_) => (format!("syncfs {target}"), Event::SyncAll { ok: true }),
            Op::Cut(file, len) => {
                let id = self.id_of(file);
                (format!("ftruncate {target} {len}"), Event::Cut { id, len })
            }
            Op::Allocate(_, at, len) => (format!("fallocate {target} {at}+{len}"), Event::Seen),
            Op::Rename(old, new, over) => {
                let to_path = self.named(new);
                // Two names of one file: the rename did nothing, as rename(2) says, so no cut can
                // make a move of it.
                let one_file = match (
                    rustix::fs::statat(old.0, old.1, AtFlags::SYMLINK_NOFOLLOW),
                    rustix::fs::statat(new.0, new.1, AtFlags::SYMLINK_NOFOLLOW),
                ) {
                    (Ok(one), Ok(two)) => key(&one) == key(&two),
                    _ => false,
                };
                let ((from, from_name), (to, to_name)) = (self.name(old), self.name(new));
                let word = match over {
                    true => "rename",
                    false => "rename-noreplace",
                };
                match one_file {
                    true => (format!("{word} {target} {to_path} (one file)"), Event::Seen),
                    false => {
                        let event = Event::Rename {
                            from,
                            from_name,
                            to,
                            to_name,
                        };
                        (format!("{word} {target} {to_path}"), event)
                    }
                }
            }
            Op::Link(old, new) => {
                let to_path = self.named(new);
                let ((from, from_name), (to, to_name)) = (self.name(old), self.name(new));
                let event = Event::Link {
                    from,
                    from_name,
                    to,
                    to_name,
                };
                (format!("link {target} {to_path}"), event)
            }
            Op::Unlink(at) => {
                let (parent, name) = self.name(at);
                (format!("unlink {target}"), Event::Unlink { parent, name })
            }
            Op::RemoveFolder(at) => {
                let (parent, name) = self.name(at);
                (
                    format!("rmdir {target}"),
                    Event::RemoveFolder { parent, name },
                )
            }
        };
        self.push(line, event);
    }

    /// Record the op that failed. A failed sync leaves the writes and names before it in doubt.
    fn record_failed(&mut self, op: &Op<'_>, target: &str) {
        let event = match *op {
            Op::SyncData(file) | Op::Sync(file) => Event::Sync {
                id: self.id_of(file),
                ok: false,
            },
            Op::SyncAll(_) => Event::SyncAll { ok: false },
            _ => Event::Seen,
        };
        self.push(format!("{} {target} failed", op.step()), event);
    }

    fn take_fault(&mut self, step: Step, target: &str) -> Option<Does> {
        let at = self
            .faults
            .iter()
            .position(|fault| fault.step == step && fault.path == target)?;
        Some(self.faults.remove(at).does)
    }
}

impl Recorder {
    /// Attach a recorder to `base`. The tree under it as it is now counts as on the disk.
    pub(crate) fn attach(base: &Path) -> Arc<Self> {
        let (baseline, ids) = read(base);
        let recorder = Arc::new(Self {
            base: base.to_path_buf(),
            state: Mutex::new(State {
                live: baseline.clone(),
                baseline,
                ids,
                events: Vec::new(),
                faults: Vec::new(),
            }),
            gate: Mutex::new(Gate {
                held: false,
                waiting: 0,
            }),
            turned: Condvar::new(),
            walk: std::sync::atomic::AtomicBool::new(false),
            release: Mutex::new(None),
            after: Mutex::new(None),
        });
        lock(&RECORDERS).push((base.to_path_buf(), Arc::downgrade(&recorder)));
        recorder
    }

    fn run(&self, op: Op<'_>) -> io::Result<Done> {
        let done = self.run_op(op);
        let after = lock(&self.after).clone();
        if let Some(after) = after {
            after();
        }
        done
    }

    /// Run `check` after each op from now on, or no check where it is `None`.
    pub(crate) fn after_each(&self, check: Option<AfterOp>) {
        *lock(&self.after) = check;
    }

    fn run_op(&self, op: Op<'_>) -> io::Result<Done> {
        self.wait();
        let mut state = lock(&self.state);
        let target = state.target(&op);
        let done = match state.take_fault(op.step(), &target) {
            Some(Does::Stop) => {
                state.push(format!("{} {target} not run", op.step()), Event::Seen);
                return Err(io::Error::from(Errno::IO));
            }
            Some(Does::Fail(errno)) => {
                state.record_failed(&op, &target);
                return Err(io::Error::from(errno));
            }
            Some(Does::Short(n)) => {
                let shortened = match op {
                    Op::Write(file, at, bytes) => Op::Write(file, at, &bytes[..n.min(bytes.len())]),
                    other => other,
                };
                state.faults.push(Fault {
                    step: Step::Write,
                    path: target.clone(),
                    does: Does::Fail(Errno::NOSPC),
                });
                let done = perform(shortened);
                if let Ok(wrote) = &done {
                    state.record(&shortened, wrote, target);
                }
                return done;
            }
            Some(Does::Pass) | None => perform(op),
        };
        match &done {
            Ok(wrote) => state.record(&op, wrote, target),
            Err(_) if matches!(op.step(), Step::Sync | Step::SyncData | Step::SyncAll) => {
                state.record_failed(&op, &target);
            }
            Err(_) => {}
        }
        done
    }

    fn wait(&self) {
        let deadline = Instant::now() + HOLD_LIMIT;
        let mut gate = lock(&self.gate);
        if !gate.held {
            return;
        }
        gate.waiting += 1;
        self.turned.notify_all();
        while gate.held {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            gate = self
                .turned
                .wait_timeout(gate, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        gate.waiting -= 1;
    }

    /// Hold every op of the disk until the guard drops.
    pub(crate) fn hold(self: &Arc<Self>) -> Still {
        lock(&self.gate).held = true;
        Still(Arc::clone(self))
    }

    /// Wait until at least `count` ops wait at the hold, for `limit` at most. Whether they do.
    pub(crate) fn until_waiting(&self, count: usize, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        let mut gate = lock(&self.gate);
        while gate.waiting < count {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            gate = self
                .turned
                .wait_timeout(gate, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
    }

    fn fault(&self, step: Step, path: &str, does: Does) {
        lock(&self.state).faults.push(Fault {
            step,
            path: path.to_owned(),
            does,
        });
    }

    /// Make the next op `step` on `path`, below the base, fail with `errno`.
    pub(crate) fn fail(&self, step: Step, path: &str, errno: Errno) {
        self.fault(step, path, Does::Fail(errno));
    }

    /// Let the next op `step` on `path` run, so that the fault after it meets the op after that.
    pub(crate) fn pass(&self, step: Step, path: &str) {
        self.fault(step, path, Does::Pass);
    }

    /// Make the next op `step` on `path` never run, as where the process was cut before it.
    pub(crate) fn stop(&self, step: Step, path: &str) {
        self.fault(step, path, Does::Stop);
    }

    /// Make the next write of `path` write `n` bytes, and the write after it fail with `ENOSPC`.
    pub(crate) fn short(&self, path: &str, n: usize) {
        self.fault(Step::Write, path, Does::Short(n));
    }

    /// Record a commit of the part `query_log`.
    pub(crate) fn commit(&self, label: &str) {
        lock(&self.state).push(format!("commit {label}"), Event::Commit(label.to_owned()));
    }

    /// A restart of the process for the roots under the base: forget each stop of them.
    pub(crate) fn restart(&self) {
        let mut folders: Vec<super::Key> = Vec::new();
        let mut stack = vec![self.base.clone()];
        // A walk that passes over what it cannot read, as a test can leave a folder at 0000.
        while let Some(dir) = stack.pop() {
            if let Ok(meta) = std::fs::symlink_metadata(&dir)
                && meta.is_dir()
            {
                folders.push(super::Key {
                    dev: meta.dev(),
                    ino: meta.ino(),
                });
                if let Ok(entries) = std::fs::read_dir(&dir) {
                    stack.extend(entries.flatten().map(|entry| entry.path()));
                }
            }
        }
        super::STOPPED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(key, _)| !folders.contains(key));
    }

    /// Take `release` as the release of the kernel.
    pub(crate) fn kernel(&self, release: &str) {
        *lock(&self.release) = Some(release.to_owned());
    }

    /// Make each make sync folder by folder, as on a system with no `syncfs`.
    pub(crate) fn walk_folders(&self) {
        self.walk.store(true, std::sync::atomic::Ordering::Release);
    }

    /// The count of the ops recorded so far.
    pub(crate) fn mark(&self) -> usize {
        lock(&self.state).events.len()
    }

    /// The line of each op recorded from `from` on.
    pub(crate) fn lines(&self, from: usize) -> Vec<String> {
        lock(&self.state).events[from..]
            .iter()
            .map(|(line, _)| line.clone())
            .collect()
    }

    /// Visit each crash image at each cut after `from` ops or more.
    pub(crate) fn each_image(&self, from: usize, visit: &mut dyn FnMut(&Image)) {
        self.each_image_to(from, usize::MAX, visit);
    }

    /// [`each_image`](Self::each_image), up to the cut after `to` ops. No image of a later cut is built.
    pub(crate) fn each_image_to(&self, from: usize, to: usize, visit: &mut dyn FnMut(&Image)) {
        self.each_image_while(from, to, &mut |image| {
            visit(image);
            true
        });
    }

    /// [`each_image_to`](Self::each_image_to), until `visit` gives `false`. No image after that one is
    /// built.
    pub(crate) fn each_image_while(
        &self,
        from: usize,
        to: usize,
        visit: &mut dyn FnMut(&Image) -> bool,
    ) {
        let (baseline, events) = {
            let state = lock(&self.state);
            (state.baseline.clone(), state.events.clone())
        };
        images::each(&baseline, &events, from..=to.min(events.len()), visit);
    }

    /// Each crash image at each cut after `from` ops or more.
    pub(crate) fn images(&self, from: usize) -> Vec<Image> {
        let mut out = Vec::new();
        self.each_image(from, &mut |image| out.push(image.clone()));
        out
    }

    /// The tree under the base as a read of it sees it now.
    pub(crate) fn on_disk(&self) -> BTreeMap<String, Entry> {
        read(&self.base).0.tree()
    }

    /// The tree as every op recorded so far left it, before any cut.
    pub(crate) fn live(&self) -> BTreeMap<String, Entry> {
        lock(&self.state).live.tree()
    }
}

/// The paths whose next stat by the layer fails with `EIO`, once each.
static STAT_FAULTS: Mutex<Vec<std::path::PathBuf>> = Mutex::new(Vec::new());

/// The paths whose next check of a name by the layer, as a move makes before its link, fails with
/// `EIO`, once each.
static CHECK_FAULTS: Mutex<Vec<std::path::PathBuf>> = Mutex::new(Vec::new());

/// Make the next stat by the layer of the file at the full path `path` fail with `EIO`.
pub(crate) fn fail_stat(path: std::path::PathBuf) {
    STAT_FAULTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(path);
}

/// Whether the stat of `path` fails now: a fault that `fail_stat` set, which it takes.
pub(crate) fn stat_fails(path: &std::path::Path) -> bool {
    take_fault(&STAT_FAULTS, path)
}

/// Make the next check by the layer of the name at the full path `path` fail with `EIO`.
pub(crate) fn fail_check(path: std::path::PathBuf) {
    CHECK_FAULTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(path);
}

/// Whether the check of the name `path` fails now: a fault that `fail_check` set, which it takes.
pub(crate) fn check_fails(path: &std::path::Path) -> bool {
    take_fault(&CHECK_FAULTS, path)
}

/// Take the fault of `path` out of `faults`, where it has one.
fn take_fault(faults: &Mutex<Vec<std::path::PathBuf>>, path: &std::path::Path) -> bool {
    let mut faults = faults
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match faults.iter().position(|fault| fault == path) {
        Some(at) => {
            faults.remove(at);
            true
        }
        None => false,
    }
}

/// What a test does once a walk of the folders listed a folder, before the stat of its names.
type AfterList = Box<dyn FnOnce() + Send>;

/// The folders, by full path, whose next list by the walk of a make runs an action, once each.
static AFTER_LISTS: Mutex<Vec<(PathBuf, AfterList)>> = Mutex::new(Vec::new());

/// Run `action` once the walk of a make has listed the folder at the full path `folder`, before
/// it stats any name of the list, as a prune of a writer can run there.
pub(crate) fn after_list(folder: PathBuf, action: impl FnOnce() + Send + 'static) {
    lock(&AFTER_LISTS).push((folder, Box::new(action)));
}

/// Run and take the action of `folder`, where a test set one.
pub(crate) fn listed(folder: &Path) {
    let action = {
        let mut actions = lock(&AFTER_LISTS);
        let at = actions.iter().position(|(path, _)| path == folder);
        at.map(|at| actions.remove(at).1)
    };
    if let Some(action) = action {
        action();
    }
}
