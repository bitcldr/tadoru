//! `tadoru rewrite`: the state file rewritten with the server stopped, so the stale copies of
//! deleted and cleared values that the pages still in use keep go with the old file. The query log
//! is a log of segments, which needs no rewrite: the command never touches a file of the old query
//! log, `telemetry.sqlite`.
//!
//! The locks come in the order of a restore: the claim of the state root, the mark of a
//! restore, then the gate and the lock of the accounts where `state.sqlite` is chosen. The state
//! crate holds each file itself, from before its copy to after its rename.

use std::time::{Duration, Instant};

use config::Roots;
use state::rewrite::{AutoVacuum, Look, Root, Store, size_in_words};

use super::restore::accounts_lock;

/// A store, as `--only` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum RewriteStore {
    /// `state.sqlite`: the state file, which holds the accounts, the ledger, the serial witness and
    /// the time each record last changed.
    State,
    /// Refused: the query log is a log of segments, which needs no rewrite. Hidden from the list
    /// of the stores, and parsed only so that the refusal says why.
    #[value(hide = true)]
    Telemetry,
}

impl RewriteStore {
    /// The store of the word, or `None` for the query log, which the command refuses.
    const fn store(self) -> Option<Store> {
        match self {
            Self::State => Some(Store::State),
            Self::Telemetry => None,
        }
    }
}

/// What the command says to `--only telemetry`, before it opens anything.
const NO_LOG_REWRITE: &str = "the query log is a log of segments, which needs no rewrite, so \
                              tadoru rewrite no longer takes telemetry. A telemetry.sqlite of an \
                              older build stays as it is. Nothing was rewritten. Run it with \
                              --only state, or with no --only";

/// What a rewrite says where the state root is held. There is no route for it, so the only way in
/// is a stopped server.
const REWRITE_WAY_OUT: &str = "Stop the process that holds it, which is usually the server. Run \
                               this again, and start the server afterwards";

#[cfg(test)]
thread_local! {
    /// What a test runs between the open of the root and the claim.
    static AFTER_THE_PIN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    /// What a test runs between the locks and the check of the path that the operator gave.
    static BEFORE_THE_CHECK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// A store whose copy is larger than this gets a line of progress on standard error.
const PROGRESS_FROM: u64 = 64 * 1024 * 1024;

/// How often the line of progress comes.
const PROGRESS_EVERY: Duration = Duration::from_secs(5);

/// Why the command refuses the stores of `only` before it reads anything, the bootstrap file
/// included: `--only telemetry` names the query log, which needs no rewrite.
pub fn selection_refusal(only: &[RewriteStore]) -> Option<&'static str> {
    only.iter()
        .any(|one| one.store().is_none())
        .then_some(NO_LOG_REWRITE)
}

/// Rewrite the stores of `only`, or every store of [`Store::SWEPT`] where it is empty. Exit 0
/// where each was rewritten or had no file, 1 otherwise, and 1 for `--only telemetry`.
pub fn rewrite(roots: &Roots, only: &[RewriteStore]) -> std::process::ExitCode {
    match rewrite_reporting(roots, only) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("tadoru rewrite: {problem}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// The claim of the opened root. A test build tries again for a moment, as `claim` of the command
/// line does, because a child that another test forks holds the lock until it runs its program.
fn claimed_root(root: &Root) -> Result<state::Owner, state::StoreError> {
    #[cfg(test)]
    let taken = state::owner::testing::retried(|| root.claim());
    #[cfg(not(test))]
    let taken = root.claim();
    taken
}

pub(super) fn rewrite_reporting(roots: &Roots, only: &[RewriteStore]) -> Result<(), String> {
    // The query log first, before the root is opened: a run that names it does nothing.
    if let Some(refused) = selection_refusal(only) {
        return Err(String::from(refused));
    }
    let chosen: Vec<Store> = Store::SWEPT
        .into_iter()
        .filter(|store| only.is_empty() || only.iter().any(|one| one.store() == Some(*store)))
        .collect();
    // The root first, with no link followed, and never made: a rewrite of nothing is done.
    let Some(root) = Root::open(&roots.state.path).map_err(|error| error.to_string())? else {
        println!(
            "there is no state root at {}, so there is nothing to rewrite",
            roots.state.path.display()
        );
        return Ok(());
    };
    #[cfg(test)]
    AFTER_THE_PIN.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    // The claim, the mark of a restore and the locks of the accounts go through the descriptor of
    // the opened root, so no directory moved above it sends one of them to another root. The path
    // that the operator gave is checked again once they are held.
    let _claim = claimed_root(&root).map_err(|error| match error {
        state::StoreError::Owned { .. } => {
            format!("{error}\nthis needs the state root to itself. {REWRITE_WAY_OUT}")
        }
        other => other.to_string(),
    })?;
    if root
        .unfinished_restore()
        .map_err(|error| error.to_string())?
    {
        return Err(format!(
            "a restore of this state root started and did not finish, so it holds part of one \
             installation and part of another. Finish the restore first, or, where it cannot \
             finish, replace it with another archive: tadoru restore <archive> \
             --replace-unfinished, first without --yes. The mark is {}",
            state::backup::unfinished_path(&roots.state.path).display()
        ));
    }
    // An account command writes the state file beside a running server with no claim of the root,
    // so the claim alone does not keep it out. The state file is the one store that a run takes.
    let _accounts = match chosen.iter().any(|store| store.holds_accounts()) {
        true => Some(accounts_lock(roots, "rewrite", |waiting| {
            root.take_accounts_waiting(waiting)
        })?),
        false => None,
    };
    #[cfg(test)]
    BEFORE_THE_CHECK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    root.still_here().map_err(|error| error.to_string())?;

    // The copies that an earlier rewrite left, a copy of the state file with its verifiers among
    // them, go first, whether their store is there or not.
    for store in &chosen {
        for swept in state::rewrite::sweep(&root, *store).map_err(|error| error.to_string())? {
            match swept {
                // A copy that does not delete, or a file aside that the sweep cannot sort out,
                // stops the run before any look.
                state::rewrite::Swept::Failed(..) | state::rewrite::Swept::Unresolved(..) => {
                    return Err(format!("{}: {swept}", store.file()));
                }
                _ => println!("{swept}"),
            }
        }
    }

    // The figures of each store before any write, and the room for the largest.
    let mut looks: Vec<(Store, Look)> = Vec::new();
    let mut absent: Vec<Store> = Vec::new();
    for (at, store) in chosen.iter().enumerate() {
        match state::rewrite::look(&root, *store) {
            Ok(Some(look)) => {
                println!("{}", look_line(&look));
                looks.push((*store, look));
            }
            Ok(None) => {
                println!("no {}, nothing to rewrite", store.file());
                absent.push(*store);
            }
            // Nothing is rewritten yet, so every other chosen store that is there is not reached. A
            // store that is not there is no store that was not reached.
            Err(error) => {
                let others: Vec<Store> = chosen
                    .iter()
                    .enumerate()
                    .filter(|(other, store)| {
                        *other != at
                            && !absent.contains(store)
                            && std::fs::symlink_metadata(roots.state.path.join(store.file()))
                                .is_ok()
                    })
                    .map(|(_, store)| *store)
                    .collect();
                return Err(stopped(&error.to_string(), &[], *store, &others));
            }
        }
    }
    let free = root.free_bytes().map_err(|error| error.to_string())?;
    if let Some((largest, look)) = looks.iter().max_by_key(|(_, look)| look.needed_bytes) {
        println!(
            "the rewrite needs about {} free at most in {}, and {} is free",
            size_in_words(look.needed_bytes),
            roots.state.path.display(),
            size_in_words(free)
        );
        if look.needed_bytes > free {
            return Err(format!(
                "{} needs about {} free in {} to be rewritten, and {} is free. Nothing was \
                 rewritten. Free some space, and run it again",
                largest.file(),
                size_in_words(look.needed_bytes),
                roots.state.path.display(),
                size_in_words(free)
            ));
        }
    }

    let mut rewrote: Vec<Store> = Vec::new();
    for (at, (store, look)) in looks.iter().enumerate() {
        let began = Instant::now();
        let result = with_progress(&root, look, || state::rewrite::rewrite(&root, *store, look));
        match result {
            Ok(rewritten) => {
                let gained = match rewritten.auto_vacuum {
                    AutoVacuum::Incremental => "",
                    AutoVacuum::None | AutoVacuum::Full => ", and it has auto-vacuum now",
                };
                println!(
                    "rewrote {}: {} to {}, in {:.1} s{gained}",
                    store.file(),
                    size_in_words(rewritten.before_bytes),
                    size_in_words(rewritten.after_bytes),
                    began.elapsed().as_secs_f64()
                );
                rewrote.push(*store);
            }
            Err(error) => {
                let after: Vec<Store> = looks[at + 1..].iter().map(|(store, _)| *store).collect();
                return Err(stopped(&error.to_string(), &rewrote, *store, &after));
            }
        }
    }
    if !rewrote.is_empty() {
        println!(
            "the rewritten files no longer hold the old copies of deleted and cleared values. \
             They keep every row, the history of the accounts included. Older archives and the \
             blocks of the disk that held the old files are out of reach. Start the server"
        );
    }
    Ok(())
}

/// The refusal of `refused`, which stopped the run, with the stores that it rewrote before and the
/// stores that it did not reach, as the maintainer chose.
fn stopped(problem: &str, rewrote: &[Store], refused: Store, after: &[Store]) -> String {
    let names = |stores: &[Store]| match stores {
        [] => String::from("none"),
        stores => stores
            .iter()
            .map(|store| store.file())
            .collect::<Vec<_>>()
            .join(", "),
    };
    let mut said = format!(
        "{problem}\nrewrote: {}\nrefused: {}",
        names(rewrote),
        refused.file()
    );
    if !after.is_empty() {
        said.push_str(&format!(
            "\nnot reached: {}. Run this again once the cause is gone",
            names(after)
        ));
    }
    said
}

/// The line that says what a store holds before its rewrite, and about what it holds after.
fn look_line(look: &Look) -> String {
    let wal = match look.wal_bytes {
        0 => String::new(),
        bytes => format!(", write-ahead log {}", size_in_words(bytes)),
    };
    let mode = match look.auto_vacuum {
        AutoVacuum::Incremental => "",
        AutoVacuum::None | AutoVacuum::Full => {
            ". It has no incremental auto-vacuum, and it gets it"
        }
    };
    format!(
        "{}: main file {}{wal}, free pages {}; about {} after the rewrite{mode}",
        look.file,
        size_in_words(look.main_bytes),
        size_in_words(look.free_bytes),
        size_in_words(look.after_bytes)
    )
}

/// Run `work`, the rewrite of the store of `look`, with a line on standard error every
/// [`PROGRESS_EVERY`] where its copy is large, from the size of the copy against the estimate.
fn with_progress<T>(root: &Root, look: &Look, work: impl FnOnce() -> T) -> T {
    if look.after_bytes < PROGRESS_FROM {
        return work();
    }
    let copy = root
        .path()
        .join(format!("{}{}", look.file, state::rewrite::COPY_SUFFIX));
    let (done, stop) = std::sync::mpsc::channel::<()>();
    let copy = &copy;
    std::thread::scope(|scope| {
        scope.spawn(move || {
            while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                stop.recv_timeout(PROGRESS_EVERY)
            {
                if let Ok(written) = std::fs::metadata(copy) {
                    eprintln!(
                        "tadoru rewrite: {}, {} of about {} written",
                        look.file,
                        size_in_words(written.len()),
                        size_in_words(look.after_bytes)
                    );
                }
            }
        });
        let answer = work();
        drop(done);
        answer
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    use super::*;

    fn roots_at(state: &Path, dir: &Path) -> Roots {
        let decided = |path: &Path| config::Decided {
            path: path.to_path_buf(),
            source: config::Source::Flag,
        };
        Roots {
            config: decided(&dir.join("config")),
            state: decided(state),
            runtime: decided(dir),
        }
    }

    /// A state root under a link that changes between the open of the root and the claim: the claim
    /// and the check of the mark of a restore go to the root that was opened, which here holds the
    /// mark of a restore, so the rewrite refuses, and the other root gets no lock file. Break: the
    /// locks by the path that the operator gave (the claim and the check go to the other root,
    /// which has no mark, and the root that was opened is rewritten under no lock of its own).
    #[test]
    fn a_link_above_the_root_that_changes_sends_no_lock_elsewhere() {
        let dir = tempfile::tempdir().unwrap();
        let (one, other) = (dir.path().join("one"), dir.path().join("other"));
        for root in [&one, &other] {
            let state = root.join("state");
            std::fs::create_dir_all(&state).unwrap();
            state::testing::state_file(&state).unwrap();
        }
        // The lock file of a start, in the root that the rewrite opens alone.
        drop(state::Owner::take(&one.join("state")).unwrap());
        std::fs::write(
            state::backup::unfinished_path(&one.join("state")),
            b"a restore\n",
        )
        .unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&one, &link).unwrap();
        let file = one.join("state").join(state::STATE_FILE);
        let before = std::fs::metadata(&file).unwrap().ino();
        let moved = link.clone();
        let target = other.clone();
        AFTER_THE_PIN.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::remove_file(&moved).unwrap();
                std::os::unix::fs::symlink(&target, &moved).unwrap();
            }));
        });
        let refused = rewrite_reporting(&roots_at(&link.join("state"), dir.path()), &[]);
        let words = refused.unwrap_err();
        assert!(
            words.contains("a restore of this state root started"),
            "{words}"
        );
        assert_eq!(std::fs::metadata(&file).unwrap().ino(), before);
        assert!(!other.join("state").join(state::owner::FILE).exists());
    }

    /// A link above the root that changes after the locks are taken: the path that the operator
    /// gave names another directory, and the rewrite refuses before any store. Break: no check of
    /// the path after the locks.
    #[test]
    fn a_path_that_names_another_root_after_the_locks_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (one, other) = (dir.path().join("one"), dir.path().join("other"));
        for root in [&one, &other] {
            let state = root.join("state");
            std::fs::create_dir_all(&state).unwrap();
            state::testing::state_file(&state).unwrap();
        }
        // The lock file of a start, in the root that the rewrite opens alone.
        drop(state::Owner::take(&one.join("state")).unwrap());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&one, &link).unwrap();
        let file = one.join("state").join(state::STATE_FILE);
        let before = std::fs::metadata(&file).unwrap().ino();
        let moved = link.clone();
        let target = other.clone();
        AFTER_THE_PIN.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::remove_file(&moved).unwrap();
                std::os::unix::fs::symlink(&target, &moved).unwrap();
            }));
        });
        let refused = rewrite_reporting(&roots_at(&link.join("state"), dir.path()), &[]);
        let words = refused.unwrap_err();
        assert!(words.contains("is no longer the directory"), "{words}");
        assert_eq!(std::fs::metadata(&file).unwrap().ino(), before);
    }

    /// The rewrite of a test, on a thread of its own.
    type Rewriting = std::thread::JoinHandle<Result<(), String>>;

    /// Wait for the rewrite to say that it waits for the lock. The wait has a deadline of 30
    /// seconds. Where the sender is gone with nothing sent, the rewrite ended first, so it is
    /// joined and its end is the answer: a thread that is still on its way out has
    /// dropped its sender, and "finished" is not yet true. Where the deadline passes, the answer
    /// says whether the rewrite ended.
    fn told_or_why(
        waited: &std::sync::mpsc::Receiver<()>,
        rewrite: &mut Option<Rewriting>,
    ) -> Result<(), String> {
        use std::sync::mpsc::RecvTimeoutError;
        match waited.recv_timeout(std::time::Duration::from_secs(30)) {
            Ok(()) => Ok(()),
            Err(RecvTimeoutError::Disconnected) => {
                let ended = rewrite
                    .take()
                    .expect("the rewrite is not joined yet")
                    .join();
                Err(format!("the rewrite ended first, with {ended:?}"))
            }
            Err(RecvTimeoutError::Timeout) => Err(format!(
                "it said nothing in 30 seconds, and it has ended: {}",
                rewrite.as_ref().is_some_and(Rewriting::is_finished)
            )),
        }
    }

    /// A rewrite that ends with an error before it waits is reported with that error, and one that
    /// says that it waits is not an error. Break: the answer of `Disconnected` read without the
    /// join, which says `None` or nothing of the error.
    #[test]
    fn a_rewrite_that_ends_early_says_how_it_ended() {
        let (waits, waited) = std::sync::mpsc::channel();
        let mut early: Option<Rewriting> = Some(std::thread::spawn(move || {
            let _waits = waits;
            Err(String::from("refused before the lock"))
        }));
        let words = told_or_why(&waited, &mut early).unwrap_err();
        assert!(words.contains("refused before the lock"), "{words}");
        assert!(early.is_none(), "the thread was joined");

        let (waits, waited) = std::sync::mpsc::channel();
        let mut waiting: Option<Rewriting> = Some(std::thread::spawn(move || {
            waits.send(()).unwrap();
            Ok(())
        }));
        told_or_why(&waited, &mut waiting).unwrap();
        waiting.take().unwrap().join().unwrap().unwrap();
    }

    /// The names in `directory`, sorted.
    fn names(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Two roots: `one/state`, the root that the rewrite opens, by real directories, and
    /// `other/state`. Each holds a state file.
    fn two_roots(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let (one, other) = (dir.join("one"), dir.join("other"));
        for root in [&one, &other] {
            let state = root.join("state");
            std::fs::create_dir_all(&state).unwrap();
            state::testing::state_file(&state).unwrap();
        }
        // The lock file of a start, in the root that the rewrite opens alone.
        drop(state::Owner::take(&one.join("state")).unwrap());
        (one, other)
    }

    /// Move the real directory `one` away and put a link to `other` at its path.
    fn replace_the_parent(one: &Path, other: &Path) {
        std::fs::rename(one, one.with_file_name("one-moved")).unwrap();
        std::os::unix::fs::symlink(other, one).unwrap();
    }

    /// Put the real directory `one` back at its path.
    fn restore_the_parent(one: &Path) {
        std::fs::remove_file(one).unwrap();
        std::fs::rename(one.with_file_name("one-moved"), one).unwrap();
    }

    /// A parent of the path with no link in it is replaced by a link to another root between the
    /// open and the claim: the claim and the mark of the restore are those of the opened root,
    /// whose mark refuses the run, and the other root gets no file. Break: the claim or the check
    /// of the mark by a path.
    #[test]
    fn a_parent_replaced_after_the_open_sends_nothing_to_the_other_root() {
        let dir = tempfile::tempdir().unwrap();
        let (one, other) = two_roots(dir.path());
        std::fs::write(
            state::backup::unfinished_path(&one.join("state")),
            b"a restore\n",
        )
        .unwrap();
        let before = names(&other.join("state"));
        let (moved, target) = (one.clone(), other.clone());
        AFTER_THE_PIN.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || replace_the_parent(&moved, &target)));
        });
        let refused = rewrite_reporting(&roots_at(&one.join("state"), dir.path()), &[]);
        let words = refused.unwrap_err();
        assert!(
            words.contains("a restore of this state root started"),
            "{words}"
        );
        assert_eq!(names(&other.join("state")), before);
        assert!(state::backup::unfinished(
            &one.with_file_name("one-moved").join("state")
        ));
    }

    /// The same replacement, put back before the check of the path: the lock of the accounts that
    /// the rewrite waits for is the one of the opened root, which an account command holds there,
    /// and the other root gets no file. The rewrite of `state.sqlite` runs once the command lets go.
    /// Break: the locks of the accounts by a path (the rewrite takes those of the other root, and
    /// does not wait).
    #[test]
    fn a_parent_replaced_and_put_back_keeps_the_locks_of_the_opened_root() {
        let dir = tempfile::tempdir().unwrap();
        let (one, other) = two_roots(dir.path());
        let state_one = one.join("state");
        crate::free_locks::await_free_locks(&state_one);
        let held = match state::auth_lock::AuthLock::share_now(&state_one).unwrap() {
            state::auth_lock::Shared::Held(held) => held,
            state::auth_lock::Shared::Busy => panic!("the lock is free"),
        };
        let auth = state_one.join(state::STATE_FILE);
        let inode = std::fs::metadata(&auth).unwrap().ino();
        let before = names(&other.join("state"));
        let (waits, waited) = std::sync::mpsc::channel();
        let roots = roots_at(&state_one, dir.path());
        let (moved, target, back) = (one.clone(), other.clone(), one.clone());
        let mut rewrite = Some(std::thread::spawn(move || {
            AFTER_THE_PIN.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || replace_the_parent(&moved, &target)));
            });
            BEFORE_THE_CHECK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || restore_the_parent(&back)));
            });
            super::super::restore::RESTORE_WAITS.with(|told| *told.borrow_mut() = Some(waits));
            rewrite_reporting(&roots, &[RewriteStore::State])
        }));
        if let Err(words) = told_or_why(&waited, &mut rewrite) {
            panic!("the rewrite does not wait for the lock of the opened root: {words}");
        }
        drop(held);
        rewrite.take().unwrap().join().unwrap().unwrap();
        assert_ne!(
            std::fs::metadata(&auth).unwrap().ino(),
            inode,
            "state.sqlite was rewritten"
        );
        assert_eq!(names(&other.join("state")), before);
    }

    /// The names of the old query log that a run of an older build could leave in the state root:
    /// the store, its side files, the copy of a rewrite with its side files, and a file that a
    /// publication held aside.
    fn old_log_names() -> Vec<String> {
        let file = query_log::FILE;
        let copy = format!("{file}{}", state::rewrite::COPY_SUFFIX);
        let mut names = Vec::new();
        for base in [file, copy.as_str()] {
            for side in ["", "-wal", "-shm", "-journal"] {
                names.push(format!("{base}{side}"));
            }
        }
        names.push(format!("{copy}-aside-1-2-3-{}", "0".repeat(64)));
        names
    }

    /// Plant each of [`old_log_names`] in `state`, each with bytes and a mode of its own.
    fn plant_old_log(state: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        for (at, name) in old_log_names().iter().enumerate() {
            let path = state.join(name);
            std::fs::write(&path, format!("{name}, of the old query log")).unwrap();
            let mode = [0o600, 0o640, 0o400][at % 3];
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }

    /// The name, the bytes, the mode and the inode of each of [`old_log_names`] in `state`.
    fn old_log_in(state: &Path) -> Vec<(String, Vec<u8>, u32, u64)> {
        old_log_names()
            .into_iter()
            .map(|name| {
                let path = state.join(&name);
                let metadata = std::fs::symlink_metadata(&path).unwrap();
                (
                    name,
                    std::fs::read(&path).unwrap(),
                    metadata.mode(),
                    metadata.ino(),
                )
            })
            .collect()
    }

    /// A state root with a state file and every name of the old query log.
    fn a_root_with_the_old_log(dir: &Path) -> std::path::PathBuf {
        let state = dir.join("state");
        std::fs::create_dir_all(&state).unwrap();
        state::testing::state_file(&state).unwrap();
        // The lock file of a start.
        drop(state::Owner::take(&state).unwrap());
        plant_old_log(&state);
        state
    }

    /// A bare rewrite rewrites the state file and leaves each name of the old query log byte for
    /// byte, with its mode and its inode: the query log is a log of segments, which needs no
    /// rewrite. Break: the sweep of the command takes `query_log::FILE` as a store, which deletes
    /// the copy of a rewrite and its side files.
    #[test]
    fn a_bare_rewrite_leaves_the_old_query_log() {
        let dir = tempfile::tempdir().unwrap();
        let state = a_root_with_the_old_log(dir.path());
        let file = state.join(state::STATE_FILE);
        let inode = std::fs::metadata(&file).unwrap().ino();
        let before = old_log_in(&state);
        rewrite_reporting(&roots_at(&state, dir.path()), &[]).unwrap();
        assert_ne!(
            std::fs::metadata(&file).unwrap().ino(),
            inode,
            "state.sqlite was rewritten"
        );
        assert_eq!(old_log_in(&state), before);
    }

    /// `--only telemetry`, alone or beside `--only state`, refuses with its line before it opens the
    /// root, and every file stays: the state file by its inode, and each name of the old query log
    /// byte for byte. Break: map `telemetry` to `Store::State`, and the run rewrites the state file.
    #[test]
    fn only_telemetry_refuses_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let state = a_root_with_the_old_log(dir.path());
        let file = state.join(state::STATE_FILE);
        let inode = std::fs::metadata(&file).unwrap().ino();
        let before = old_log_in(&state);
        let listing = names(&state);
        for only in [
            &[RewriteStore::Telemetry][..],
            &[RewriteStore::State, RewriteStore::Telemetry][..],
        ] {
            let words = rewrite_reporting(&roots_at(&state, dir.path()), only).unwrap_err();
            assert_eq!(words, NO_LOG_REWRITE, "{only:?}");
            assert_eq!(std::fs::metadata(&file).unwrap().ino(), inode, "{only:?}");
            assert_eq!(old_log_in(&state), before, "{only:?}");
            assert_eq!(names(&state), listing, "{only:?}");
        }
    }
}
