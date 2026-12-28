//! The test hooks of the backup and the restore. `sweep` holds the points where a test of this
//! crate steps into the sweep of a restore, the copy of its files and the checksum of a file.
//! `stops` holds the stops of the files of a restore that a test of the binary sets, and `setup` the
//! answers of the setup check of a restore. A build where
//! the gate of a module is off has its fallback, which does nothing.

/// The points where a test of the sweep steps in. Nothing happens at them outside the tests.
#[cfg(not(test))]
pub(in crate::backup) mod sweep {
    use std::path::Path;

    #[inline(always)]
    pub(in crate::backup) fn listed(_: &Path) {}

    #[inline(always)]
    pub(in crate::backup) fn judged(_: &Path) {}

    #[inline(always)]
    pub(in crate::backup) fn reading(_: &Path) {}

    #[inline(always)]
    pub(in crate::backup) fn removed(_: &Path) -> Result<(), crate::error::StoreError> {
        Ok(())
    }

    #[inline(always)]
    pub(in crate::backup) fn flushed(_: &Path) {}

    #[inline(always)]
    pub(in crate::backup) fn writing(_: &Path) {}

    #[inline(always)]
    pub(in crate::backup) fn checksum_read() {}

    #[inline(always)]
    pub(in crate::backup) fn after_databases() {}

    #[inline(always)]
    pub(in crate::backup) fn after_generations() {}

    #[inline(always)]
    pub(in crate::backup) fn key_file_gone(_: &Path) {}

    #[inline(always)]
    pub(in crate::backup) fn staging_asked(_: u64) {}

    #[inline(always)]
    pub(in crate::backup) fn keys_name(name: &'static str) -> &'static str {
        name
    }

    #[inline(always)]
    pub(in crate::backup) fn seal_key_at(path: &'static str) -> &'static str {
        path
    }
}

/// The points where a test of another crate stops the files of a restore, as a crash would there:
/// right before or right after the file of one path is put in place. Only the feature
/// `test-support` builds them, and only in a build with debug assertions. Only the tests of
/// `tadoru` turn the feature on, so an ordinary build of the binary has none, and a release build
/// of `--all-targets` has none either. Review asked for a stop inside the real loop of the files.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub mod stops {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    use crate::error::StoreError;

    /// The side of the write of its file that a stop is on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Side {
        Before,
        After,
    }

    /// What a test runs on the thread of a restore, at the file of a path.
    pub type Run = (PathBuf, Box<dyn FnMut()>);

    thread_local! {
        static AT: RefCell<Option<(PathBuf, Side)>> = const { RefCell::new(None) };
        static RENAMING: RefCell<Option<Run>> = const { RefCell::new(None) };
    }

    /// Stop each restore on this thread at the file of `at`, on its side, or nowhere with `None`.
    pub fn stop_at(at: Option<(PathBuf, Side)>) {
        AT.with(|cell| *cell.borrow_mut() = at);
    }

    /// Run something in each restore on this thread at the file of a path, after the leftovers of a
    /// database beside it are removed and its copy is written, right before the rename that puts it
    /// in place, or nowhere with `None`.
    pub fn run_before_rename(at: Option<Run>) {
        RENAMING.with(|cell| *cell.borrow_mut() = at);
    }

    pub(in crate::backup) fn renaming(path: &Path) {
        RENAMING.with(|cell| {
            if let Some((at, run)) = cell.borrow_mut().as_mut()
                && at == path
            {
                run();
            }
        });
    }

    /// End the process at the step `step` of a restore, where `TADORU_TEST_RESTORE_ABORT` names
    /// it, as a crash there would: no unwind, and no close of a database. A line on standard error
    /// says first that the step was reached, for the test that waits for it. No core is written: a
    /// host that pipes a core to a program reads the whole process first, and the test would wait
    /// seconds for it.
    pub fn abort_at(step: &str) {
        if std::env::var("TADORU_TEST_RESTORE_ABORT").is_ok_and(|named| named == step) {
            eprintln!("reached {step}");
            #[cfg(target_os = "linux")]
            let _ = rustix::process::set_dumpable_behavior(
                rustix::process::DumpableBehavior::NotDumpable,
            );
            std::process::abort();
        }
    }

    pub(in crate::backup) fn reached(path: &Path, side: Side) -> Result<(), StoreError> {
        abort_at(&format!(
            "{}:{}",
            path.display(),
            match side {
                Side::Before => "before",
                Side::After => "after",
            }
        ));
        AT.with(|cell| match cell.borrow().as_ref() {
            Some((at, on)) if at == path && *on == side => Err(StoreError::failed(
                "restoring a file",
                &crate::backup::Message(format!(
                    "a test stopped the restore {} {}",
                    match side {
                        Side::Before => "before",
                        Side::After => "after",
                    },
                    path.display()
                )),
            )),
            _ => Ok(()),
        })
    }
}

/// Outside the feature `test-support`, or in a build without debug assertions, the stops of the
/// files do nothing.
#[cfg(not(all(debug_assertions, feature = "test-support")))]
pub(in crate::backup) mod stops {
    use std::path::Path;

    use crate::error::StoreError;

    pub(in crate::backup) enum Side {
        Before,
        After,
    }

    pub(in crate::backup) fn reached(_: &Path, _: Side) -> Result<(), StoreError> {
        Ok(())
    }

    pub(in crate::backup) fn renaming(_: &Path) {}

    /// The step of a restore where a test of the binary ends the process: nothing here.
    pub fn abort_at(_: &str) {}
}

#[cfg(test)]
pub(crate) use sweep::*;
#[cfg(not(test))]
pub(in crate::backup) use sweep::*;

/// The points where a test of the sweep steps in: after a directory is listed, after each
/// removal, which can fail as a crash there would, after each flush, which it records, and before
/// each restored file is written.
#[cfg(test)]
pub(crate) mod sweep {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    type Listed = Box<dyn FnMut(&Path)>;

    thread_local! {
        pub(crate) static LISTED: RefCell<Option<Listed>> = RefCell::new(None);
        /// What a test does after a walk judged an entry by its name, before it opens it.
        pub(crate) static JUDGED: RefCell<Option<Listed>> = RefCell::new(None);
        /// What a test does after the walk of a backup, before it opens a secret to read it.
        pub(crate) static READING: RefCell<Option<Listed>> = RefCell::new(None);
        pub(crate) static WRITING: RefCell<Option<Listed>> = RefCell::new(None);
        pub(crate) static FAIL_AFTER: RefCell<Option<usize>> = const { RefCell::new(None) };
        pub(crate) static FLUSHED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        /// The name that a look for the directory of the keys of the signed zones finds, as a
        /// directory that folds case finds one that it lists in another spelling.
        pub(crate) static KEYS_NAME: std::cell::Cell<Option<&'static str>> =
            const { std::cell::Cell::new(None) };
        /// The path that a look for the key of the second factors finds, for the same reason.
        pub(crate) static SEAL_KEY_AT: std::cell::Cell<Option<&'static str>> =
            const { std::cell::Cell::new(None) };
    }

    pub(in crate::backup) fn keys_name(name: &'static str) -> &'static str {
        KEYS_NAME.with(std::cell::Cell::get).unwrap_or(name)
    }

    pub(in crate::backup) fn seal_key_at(path: &'static str) -> &'static str {
        SEAL_KEY_AT.with(std::cell::Cell::get).unwrap_or(path)
    }

    pub(in crate::backup) fn listed(relative: &Path) {
        LISTED.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(relative);
            }
        });
    }

    pub(in crate::backup) fn reading(relative: &Path) {
        READING.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(relative);
            }
        });
    }

    pub(in crate::backup) fn judged(relative: &Path) {
        JUDGED.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(relative);
            }
        });
    }

    pub(in crate::backup) fn removed(relative: &Path) -> Result<(), crate::error::StoreError> {
        FAIL_AFTER.with(|left| match left.borrow_mut().as_mut() {
            Some(0) => Err(crate::error::StoreError::failed(
                "a test",
                &crate::backup::Message(format!(
                    "a fault after the removal of {}",
                    relative.display()
                )),
            )),
            Some(left) => {
                *left -= 1;
                Ok(())
            }
            None => Ok(()),
        })
    }

    pub(in crate::backup) fn flushed(relative: &Path) {
        FLUSHED.with(|flushed| flushed.borrow_mut().push(relative.to_path_buf()));
    }

    pub(in crate::backup) fn writing(relative: &Path) {
        WRITING.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(relative);
            }
        });
    }

    thread_local! {
        /// How many files this thread read for their checksum, for the tests that count the reads.
        pub(crate) static CHECKSUM_READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        /// What a test runs in `write` after the first snapshot of the state file, on its own
        /// thread.
        pub(crate) static AFTER_DATABASES: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
        /// What a test runs in `write` where a zone had no key file at the first look, before the
        /// second one.
        pub(crate) static KEY_FILE_GONE: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
    }

    #[cfg(debug_assertions)]
    thread_local! {
        /// What a test runs in `write` after the copy of the generations and before the copy of
        /// the serial witness, on its own thread.
        pub(crate) static AFTER_GENERATIONS: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
    }

    pub(in crate::backup) fn checksum_read() {
        CHECKSUM_READS.with(|reads| reads.set(reads.get() + 1));
    }

    pub(in crate::backup) fn after_databases() {
        AFTER_DATABASES.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
    }

    pub(in crate::backup) fn key_file_gone(_: &Path) {
        KEY_FILE_GONE.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
    }

    #[cfg(debug_assertions)]
    pub(in crate::backup) fn after_generations() {
        AFTER_GENERATIONS.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
    }

    #[cfg(not(debug_assertions))]
    pub(in crate::backup) fn after_generations() {}

    thread_local! {
        /// The bytes that the last staging folder of a restore on this thread asked room for,
        /// where one was made, for the tests that count the makes and the room.
        pub(crate) static ASKED: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    }

    pub(in crate::backup) fn staging_asked(bytes: u64) {
        ASKED.with(|asked| asked.set(Some(bytes)));
    }
}

/// The switch of the check of the names for the tests: the next check on this thread folds whole
/// paths alone, as a build before that check did, so a test can make the archive and the mark that
/// such a build makes. A build with neither has the fallback, which never folds whole paths.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub mod names {
    use std::cell::Cell;

    thread_local! {
        static WHOLE_PATH_ONCE: Cell<bool> = const { Cell::new(false) };
    }

    /// Make the next check of the names on this thread fold whole paths alone.
    pub fn whole_path_once() {
        WHOLE_PATH_ONCE.with(|once| once.set(true));
    }

    /// Whether a test asked for the check of whole paths, which this takes.
    pub(in crate::backup) fn whole_path() -> bool {
        WHOLE_PATH_ONCE.with(Cell::take)
    }
}

/// The fallback of [`names`] in a build without the switch.
#[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
pub(in crate::backup) mod names {
    #[inline(always)]
    pub(in crate::backup) fn whole_path() -> bool {
        false
    }
}

/// The answers that a test gives the setup check of a restore (`supported_setup`), in place of its
/// reads: one per call, first in, first out, on the thread that set them. A call takes the first,
/// reads nothing and makes no probe, so a test gives a first call one answer and a second call
/// another. Only a build with debug assertions and `test-support`, or a test of this crate, has
/// them. Each other build has the fallback, which gives no answer, so every call reads.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub mod setup {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    #[cfg(target_os = "linux")]
    use std::path::Path;

    use crate::backup::{Setup, Unsupported};

    thread_local! {
        static ANSWERS: RefCell<VecDeque<Result<Setup, Unsupported>>> =
            const { RefCell::new(VecDeque::new()) };
    }

    /// Give the next call of the setup check on this thread that has no answer yet `answer`.
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    pub fn set_setup_for_tests(answer: Result<Setup, Unsupported>) {
        ANSWERS.with(|answers| answers.borrow_mut().push_back(answer));
    }

    pub(in crate::backup) fn taken() -> Option<Result<Setup, Unsupported>> {
        ANSWERS.with(|answers| answers.borrow_mut().pop_front())
    }

    impl Setup {
        /// A setup for a test, with the facts of the normal forms of the two roots, the state root
        /// first, and no mount table or identities: [`Setup::inside_a_root`] gives `None` for every
        /// path.
        #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
        pub fn for_tests(folds_normal_forms: [bool; 2]) -> Self {
            Self {
                folds_normal_forms,
                identities: None,
                #[cfg(target_os = "linux")]
                places: None,
            }
        }

        /// A setup for a test over a mount table that the test writes in the form of
        /// `/proc/self/mountinfo`, through the same parse, the same rules of the mounts and the same
        /// places as a real check. `roots` gives the real path of each root and the ID of its mount in
        /// `table`, the state root first. `asked` gives the mount ID of each other path that
        /// [`Setup::inside_a_root`] is to look up in the table. A path not in `asked` lies outside
        /// both roots.
        ///
        /// # Errors
        ///
        /// The refusal that a real check gives for that table and those roots.
        #[cfg(all(
            target_os = "linux",
            debug_assertions,
            any(test, feature = "test-support")
        ))]
        pub fn for_tests_with_mounts(
            folds_normal_forms: [bool; 2],
            table: &str,
            roots: [(&Path, u64); 2],
            asked: &[(&Path, u64)],
        ) -> Result<Self, Unsupported> {
            let mounts = crate::backup::mounts::parsed(table.as_bytes())
                .map_err(crate::backup::setup::table_unreadable)?;
            let [(state, state_id), (config, config_id)] = roots;
            crate::backup::setup::mounts_under(
                mounts.iter().map(|mount| mount.point.as_path()),
                [state, config],
            )?;
            crate::backup::setup::overlapping_paths(state, config)?;
            let mut places =
                crate::backup::mounts::Places::of(mounts, [(state, state_id), (config, config_id)])
                    .map_err(crate::backup::setup::table_unreadable)?;
            places.given = Some(
                asked
                    .iter()
                    .map(|(path, id)| (path.to_path_buf(), *id))
                    .collect(),
            );
            if places.overlap() {
                return Err(crate::backup::setup::overlap(state, config));
            }
            Ok(Self {
                folds_normal_forms,
                identities: None,
                places: Some(places),
            })
        }
    }
}

/// The fallback of [`setup`] in a build without the seam: no answer, so the check reads.
#[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
pub(in crate::backup) mod setup {
    use crate::backup::{Setup, Unsupported};

    #[inline(always)]
    pub(in crate::backup) fn taken() -> Option<Result<Setup, Unsupported>> {
        None
    }
}

/// Archives for tests that a backup of this build does not write, but a build before the check of
/// the names could: an archive written again from an archive of this build, with its files and its
/// manifest changed by the test, and none of the checks of a backup.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub mod older_archive {
    use std::path::{Path, PathBuf};

    /// Write the archive `from` again at `to`: its files unpacked into a scratch folder, `edit` run
    /// over the folder of its state root and its manifest, and the archive written from the result
    /// with the writer of a backup. Each entry of the manifest whose file stands in the folder gets the
    /// size and the checksum of that file, so an entry that `edit` adds needs a path alone. An entry
    /// whose file is gone stays as `edit` left it. With `passphrase`, the manifest is signed as a
    /// backup signs it, where it names keys.
    ///
    /// # Panics
    ///
    /// Where a step fails: it is for tests alone.
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    pub fn rewritten(
        from: &Path,
        to: &Path,
        passphrase: Option<&tadoru_core::Secret>,
        edit: impl FnOnce(&Path, &mut crate::backup::Manifest),
    ) {
        let scratch = tempfile::tempdir().unwrap();
        let file = std::fs::File::open(from).unwrap();
        tar::Archive::new(flate2::read::GzDecoder::new(file))
            .unpack(scratch.path())
            .unwrap();
        let text = std::fs::read(scratch.path().join(crate::backup::MANIFEST)).unwrap();
        let mut manifest: crate::backup::Manifest = serde_json::from_slice(&text).unwrap();
        let state = scratch.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        edit(&state, &mut manifest);
        for entry in &mut manifest.entries {
            let staged = state.join(&entry.path);
            if staged.is_file() {
                entry.bytes = std::fs::metadata(&staged).unwrap().len();
                entry.blake3 = crate::backup::checksum(&staged).unwrap();
            }
        }
        let files: Vec<(PathBuf, PathBuf)> = crate::backup::walk(&state, &state).unwrap();
        let text = serde_json::to_vec_pretty(&manifest).unwrap();
        let signed = passphrase.and_then(|passphrase| {
            let encryption = manifest.encryption.as_ref()?;
            let keys = encryption.keys.as_ref()?;
            crate::backup::mac::Sealing::of(passphrase, encryption, keys)
                .unwrap()
                .sign(&text)
        });
        let out = std::fs::File::create(to).unwrap();
        crate::backup::written::tarred(out, &text, signed.as_deref(), &files).unwrap();
    }
}
