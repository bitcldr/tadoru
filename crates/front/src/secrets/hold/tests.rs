//! The harness of the tests of a change of `tls_pkcs12_password` in the secret task, with a real
//! ledger, real listeners and the preflight of the binary, and the tests of a write and a clear of
//! the password alone, which hold `prune.lock` and settle a stage first.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tadoru_core::{NodeSecret, Secret};

use crate::certificates::testing::{fixture, placed};
use crate::secrets::files::hooks::When;
use crate::secrets::{Failure, Files, Outcome, SecretBook, Secrets, Step, Stopper};

/// The preflight of the binary, as far as the PKCS #12 file goes: the save of a command reads its
/// file with the passwords that the book gives that command.
struct Reads(Arc<crate::listeners::Listeners>);

impl config::command::Preflight for Reads {
    fn preflight(&self, snapshot: &settings::Snapshot) -> Result<(), config::MachineRefusal> {
        self.0
            .certificate_for(snapshot)
            .map(drop)
            .map_err(config::MachineRefusal::Certificate)
    }

    fn preflight_for(
        &self,
        snapshot: &settings::Snapshot,
        command: &config::CommandId,
    ) -> Result<(), config::MachineRefusal> {
        // A save that stops inside its preflight, as a crash, leaves its row `received`.
        assert_ne!(
            command.as_str(),
            "crashed",
            "the save of the test stops here"
        );
        self.0
            .certificate_for_command(snapshot, Some(command))
            .map(drop)
            .map_err(config::MachineRefusal::Certificate)
    }
}

/// A running secret task over a node whose revision names file A with password `secret`.
pub(crate) struct Task {
    pub(crate) runtime: tokio::runtime::Runtime,
    pub(crate) dir: tempfile::TempDir,
    pub(crate) manager: Arc<config::ConfigManager>,
    pub(crate) secrets: Secrets,
    pub(crate) stopper: Option<Stopper>,
    pub(crate) files: Files,
    pub(crate) book: Arc<SecretBook>,
    pub(crate) a: PathBuf,
}

impl Task {
    pub(crate) fn new() -> Self {
        Self::every(Duration::from_secs(30))
    }

    /// A task whose timer settles every `every`.
    pub(crate) fn every(every: Duration) -> Self {
        Self::with(every, |_, _| {})
    }

    /// A task whose timer settles every `every`, with the hooks that `shape` puts in the task, from
    /// the manager.
    pub(in crate::secrets) fn with(
        every: Duration,
        shape: impl FnOnce(&Arc<config::ConfigManager>, &mut crate::secrets::Inner),
    ) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| config::Decided {
            path: dir.path().join(name),
            source: config::Source::Flag,
        };
        let roots = config::Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        state::testing::state_file(&roots.state.path).unwrap();
        state::prune_lock::PruneLock::make(&roots.state.path).unwrap();
        let files = Files::new(roots.state.path.clone());
        let written = files.write(NodeSecret::TlsPkcs12Password, &Secret::new("secret"));
        assert!(matches!(written, Outcome::Committed { synced: Ok(()), .. }));
        let book = Arc::new(SecretBook::new(crate::secrets::open(&files)));
        let (listeners, _stopping) = crate::listeners::Listeners::new(
            1232,
            runtime.handle().clone(),
            std::env::temp_dir(),
            Arc::clone(&book),
        );
        let live = Arc::new(settings::Live::starting());
        let manager = Arc::new(
            config::ConfigManager::open(&roots)
                .unwrap()
                .with_live(Arc::clone(&live))
                .with_preflight(Box::new(Reads(Arc::clone(&listeners)))),
        );
        manager.adopt(tadoru_core::UnixSeconds::new(100)).unwrap();
        let a = placed(dir.path(), "a.p12", &fixture("p256.p12"), 0o600);
        let named = config::Command {
            id: config::CommandId::new("first").unwrap(),
            origin: tadoru_core::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: payload(&a),
        };
        manager
            .submit(named, tadoru_core::UnixSeconds::new(150))
            .unwrap();
        let certificate = crate::secrets::Certificate { listeners, live };
        let (secrets, stopper, _) = runtime.block_on(async {
            crate::secrets::spawn_with(
                runtime.handle(),
                files.clone(),
                Arc::clone(&book),
                |inner| {
                    inner.certificate = Some(certificate);
                    inner.config = Some(Arc::clone(&manager));
                    inner.settle_every = every;
                    shape(&manager, inner);
                },
            )
        });
        Self {
            runtime,
            dir,
            manager,
            secrets,
            stopper: Some(stopper),
            files,
            book,
            a,
        }
    }

    pub(crate) fn p12(&self, name: &str, fixture_name: &str) -> PathBuf {
        placed(self.dir.path(), name, &fixture(fixture_name), 0o600)
    }

    pub(crate) fn password(&self) -> Option<String> {
        std::fs::read_to_string(
            self.dir
                .path()
                .join("state/secrets/node/tls_pkcs12_password"),
        )
        .ok()
    }

    pub(crate) fn stage_names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.dir.path().join("state/secrets/node"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with(".tls_pkcs12_password."))
            .collect();
        names.sort();
        names
    }

    pub(crate) fn current(&self) -> u64 {
        self.manager
            .generations()
            .current()
            .unwrap()
            .unwrap()
            .value()
    }

    pub(crate) fn state_root(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    /// A stage of `value` whose command names `file` and lands, as a pair leaves it where its end
    /// did not run: the book holds the stage, its save read `file` with it, and the row says
    /// `activated`.
    pub(crate) fn landed_stage(&self, file: &Path, value: &str) -> crate::secrets::Record {
        // Held as a pair holds it, so the timer does not settle the stage before its save.
        crate::free_lock::await_free(&self.state_root().join(state::prune_lock::FILE));
        let held = state::prune_lock::PruneLock::try_take_if_made(&self.state_root()).unwrap();
        assert!(
            matches!(held, state::prune_lock::Taken::Held(_)),
            "{held:?}"
        );
        let record = crate::secrets::Record {
            transaction: crate::secrets::Transaction::new(),
            command: config::CommandId::new("landed").unwrap(),
            path: file.to_owned(),
        };
        self.files
            .write_stage(&record, &Secret::new(value))
            .unwrap();
        self.book.publish_staging(
            None,
            crate::secrets::Staging::of(&self.files.look_stage().found),
        );
        self.manager
            .submit(
                config::Command {
                    id: record.command.clone(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: payload(file),
                },
                tadoru_core::UnixSeconds::new(160),
            )
            .unwrap();
        record
    }

    /// Write `value` alone, to its answer.
    pub(crate) fn write(&self, value: &str) -> crate::secrets::Answer {
        self.runtime.block_on(
            self.secrets
                .write(NodeSecret::TlsPkcs12Password, Secret::new(value)),
        )
    }

    /// Wait up to ten seconds for `done`.
    pub(crate) fn wait_until(&self, what: &str, mut done: impl FnMut() -> bool) {
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(std::time::Instant::now() < until, "{what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        if let Some(stopper) = self.stopper.take() {
            self.runtime.block_on(stopper.stop());
        }
    }
}

/// The change of `node.toml` of a pair, as the route builds it.
pub(crate) fn payload(file: &Path) -> config::Payload {
    let node = PathBuf::from("node.toml");
    let unset = |setting: &str| config::Payload::Unset {
        path: node.clone(),
        setting: setting.to_owned(),
    };
    config::Payload::Batch(vec![
        config::Payload::Set {
            path: node.clone(),
            setting: String::from("tls_pkcs12_file"),
            value: toml::Value::String(file.to_str().unwrap().to_owned()).to_string(),
        },
        unset("tls_certificate_file"),
        unset("tls_private_key_file"),
        unset("tls_self_signed"),
    ])
}

/// A missing `prune.lock` refuses a write of the password alone in a running server, and nothing
/// is written. Break: go on with no lock at `Missing` in `take_prune_lock`.
#[test]
fn a_missing_lock_refuses_a_write_alone() {
    let task = Task::new();
    std::fs::remove_file(task.state_root().join(state::prune_lock::FILE)).unwrap();
    let written = task.runtime.block_on(
        task.secrets
            .write(NodeSecret::TlsPkcs12Password, Secret::new("secret")),
    );
    assert!(matches!(written, Err(Failure::LockMissing)), "{written:?}");
    assert_eq!(task.password().as_deref(), Some("secret"));
}

/// Whether `prune.lock` is free: no open file of this process is the lock, looked at first with no
/// wait, and a try takes it once no child process that another test starts has a copy of the last
/// hold.
fn lock_free(task: &Task) -> bool {
    let lock = task.state_root().join(state::prune_lock::FILE);
    #[cfg(target_os = "linux")]
    {
        let named = std::fs::canonicalize(&lock).unwrap();
        let open = std::fs::read_dir("/proc/self/fd").unwrap();
        if open
            .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
            .any(|path| path == named)
        {
            return false;
        }
    }
    crate::free_lock::await_free(&lock);
    matches!(
        state::prune_lock::PruneLock::try_take_if_made(&task.state_root()),
        Ok(state::prune_lock::Taken::Held(_))
    )
}

/// A revision that names no PKCS #12 file, so a clear of the password is not refused.
fn no_pkcs12_file(task: &Task) {
    let command = config::Command {
        id: config::CommandId::new("unset").unwrap(),
        origin: tadoru_core::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::Unset {
            path: PathBuf::from("node.toml"),
            setting: String::from("tls_pkcs12_file"),
        },
    };
    task.manager
        .submit(command, tadoru_core::UnixSeconds::new(170))
        .unwrap();
}

/// A write and a clear of the password alone that succeed answer as they did before the hold, and
/// let `prune.lock` go with their answer. Break: make `hold_for` answer `Pending` where its
/// settle left nothing.
#[test]
fn a_write_and_a_clear_alone_let_prune_lock_go() {
    let task = Task::new();
    let refused = task.write("wrong");
    assert!(
        matches!(refused, Err(Failure::Refused(_))),
        "{} opens with the password secret alone: {refused:?}",
        task.a.display()
    );
    assert!(lock_free(&task));
    assert!(matches!(
        task.write("secret"),
        Ok(crate::secrets::Done::Committed { .. })
    ));
    assert!(lock_free(&task));
    no_pkcs12_file(&task);
    let cleared = task
        .runtime
        .block_on(task.secrets.clear(NodeSecret::TlsPkcs12Password));
    assert!(
        matches!(cleared, Ok(crate::secrets::Done::Committed { .. })),
        "{cleared:?}"
    );
    assert!(lock_free(&task));
    assert_eq!(task.password(), None);
}

/// A write alone after a stage whose command landed settles it first: the stage is promoted, and
/// then the value of the write is put in place. Break: make `hold_for` answer `Pending` where its
/// settle left nothing.
#[test]
fn a_write_alone_promotes_a_landed_stage_first() {
    let task = Task::new();
    let b = task.p12("b.p12", "p256-other.p12");
    task.landed_stage(&b, "other");
    assert!(task.write("other").is_ok());
    assert_eq!(task.stage_names(), Vec::<String>::new());
    assert_eq!(task.password().as_deref(), Some("other"));
    assert!(!task.book.load().staging.kept());
}

/// A save of another route that starts while a write of the password alone tries its value waits
/// for the write, and its preflight then reads with the new password: a file that opens with the
/// old one alone never comes into force beside the new password. Break: run the write of the
/// password outside the lock of the applier.
#[test]
fn a_save_waits_for_a_write_alone_under_the_lock_of_the_applier() {
    let (saved, saving) = std::sync::mpsc::channel();
    let task = Task::with(Duration::from_secs(30), |manager, inner| {
        let manager = Arc::clone(manager);
        let saved = std::sync::Mutex::new(Some(saved));
        inner.hooks = crate::secrets::Hooks {
            before_rename: None,
            after_try: Some(Arc::new(move || {
                let Some(saved) = saved.lock().unwrap().take() else {
                    return;
                };
                let manager = Arc::clone(&manager);
                let (started, starting) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let _ = started.send(());
                    let c = manager.roots().state.path.parent().unwrap().join("c.p12");
                    let command = config::Command {
                        id: config::CommandId::new("beside").unwrap(),
                        origin: tadoru_core::ChangeOrigin::Filesystem,
                        authority: tadoru_core::rights::Authority::Server,
                        acting: tadoru_core::Acting::server(),
                        revision: None,
                        payload: payload(&c),
                    };
                    let _ = saved.send(manager.submit(command, tadoru_core::UnixSeconds::new(180)));
                });
                starting.recv().unwrap();
                // A save that runs beside the write lands well inside this.
                std::thread::sleep(Duration::from_millis(500));
            })),
            after_commit: None,
        };
    });
    no_pkcs12_file(&task);
    // File C opens with the password of before alone.
    task.p12("c.p12", "p256.p12");
    let before = task.current();
    assert!(task.write("other").is_ok());
    let save = saving.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(save.is_err(), "the save of file C landed: {save:?}");
    assert_eq!(task.current(), before);
    assert_eq!(task.password().as_deref(), Some("other"));
}

/// The stage of a write that failed, whose clean-up failed too, stays on the disk while the book
/// holds none. The timer reads `secrets/node/` and removes it, so a backup is not refused for long.
/// Break: settle by the timer only where the book keeps a stage.
#[test]
fn the_timer_removes_a_stage_whose_clean_up_failed() {
    let task = Task::every(Duration::from_millis(200));
    let b = task.p12("b.p12", "p256-other.p12");
    let record = crate::secrets::Record {
        transaction: crate::secrets::Transaction::new(),
        command: config::CommandId::new("unsubmitted").unwrap(),
        path: b,
    };
    // The timer runs all the time and skips a tick while `prune.lock` is held, so it cannot remove
    // the stage before the test looks.
    let held = super::take_prune_lock(
        &task.state_root(),
        std::time::Instant::now() + Duration::from_secs(10),
    );
    assert!(held.is_ok(), "prune.lock was not taken");
    task.files.faults.fail(Step::SyncRoot, When::Before);
    task.files.faults.fail(Step::UnlinkRecord, When::Before);
    assert!(
        task.files
            .write_stage(&record, &Secret::new("other"))
            .is_err()
    );
    task.files.faults.clear();
    assert!(!task.stage_names().is_empty());
    assert!(!task.book.load().staging.kept());
    drop(held);
    task.wait_until("the timer did not remove the stage", || {
        task.stage_names().is_empty()
    });
    assert_eq!(task.password().as_deref(), Some("secret"));
}

/// A temporary file of a write of the stage that a fault left holds the new password: the timer
/// removes it, as it removes a value of no record. Break: leave the temporary files out of the
/// leftovers of `look_stage`.
#[test]
fn the_timer_removes_a_temporary_file_of_a_stage() {
    let task = Task::every(Duration::from_millis(200));
    let node = task.state_root().join("secrets/node");
    let temporary = node.join(".tls_pkcs12_password.staged.tmp");
    std::fs::write(&temporary, "other").unwrap();
    std::fs::set_permissions(
        &temporary,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    task.wait_until("the timer did not remove the temporary file", || {
        !temporary.exists()
    });
}

/// A promote whose rename fails, and whose look after it fails too, leaves the name unsettled and
/// the book with no stage, while the disk still holds it. The timer settles the stage from the
/// disk: the password of the stage is put in place. Break: settle by the timer only where the
/// book keeps a stage.
#[test]
fn the_timer_finishes_a_promote_whose_end_is_unknown() {
    let task = Task::every(Duration::from_millis(200));
    let b = task.p12("b.p12", "p256-other.p12");
    task.landed_stage(&b, "other");
    task.files.faults.fail(Step::Promote, When::Before);
    task.files.faults.fail(Step::Look, When::Before);
    let written = task.write("other");
    assert!(matches!(written, Err(Failure::Pending(_))), "{written:?}");
    assert!(!task.book.load().staging.kept());
    task.files.faults.clear();
    task.wait_until("the timer did not finish the promote", || {
        task.stage_names().is_empty()
    });
    assert_eq!(task.password().as_deref(), Some("other"));
    assert!(matches!(
        task.book.load().entry(NodeSecret::TlsPkcs12Password).held,
        crate::secrets::Held::Set { .. }
    ));
}

/// A stage whose command is in force with its file, where neither password opens the file, keeps
/// a pair and every settle back. A write alone of the password that opens the file in force goes
/// through, and replaces the stage. Break: answer `Pending` for that keep, as for every other.
#[test]
fn a_write_alone_replaces_a_stage_that_neither_password_opens_with() {
    let task = Task::new();
    let b = task.p12("b.p12", "p256-other.p12");
    task.landed_stage(&b, "other");
    // The file at its path changes by hand to one that opens with a third password alone.
    std::fs::write(&b, fixture("p256-canary-a.p12")).unwrap();
    let third = "canary-a-7f3e9b21d4c6";
    let refused = task.write("wrong");
    assert!(matches!(refused, Err(Failure::Refused(_))), "{refused:?}");
    assert!(!task.stage_names().is_empty());
    assert!(task.write(third).is_ok());
    assert_eq!(task.stage_names(), Vec::<String>::new());
    assert_eq!(task.password().as_deref(), Some(third));
    assert!(!task.book.load().staging.kept());
}

/// A revision that takes the PKCS #12 file out lands, and the sync of the directory of its pointer
/// fails, here because `generations/` can no longer be listed: a power cut could still bring back
/// the revision of file A. A clear of the password then writes nothing, and once the pointer syncs
/// it goes through. Break: run the change of the password on any pointer.
#[test]
fn a_clear_after_a_pointer_that_did_not_sync_writes_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        return;
    }
    let task = Task::new();
    let generations = task.state_root().join("generations");
    let mode = |bits| std::fs::set_permissions(&generations, std::fs::Permissions::from_mode(bits));
    mode(0o300).unwrap();
    no_pkcs12_file(&task);
    let cleared = task
        .runtime
        .block_on(task.secrets.clear(NodeSecret::TlsPkcs12Password));
    mode(0o700).unwrap();
    assert!(
        matches!(
            &cleared,
            Err(Failure::Unwritten(failed)) if failed.step == Step::Pointer
        ),
        "{cleared:?}"
    );
    assert_eq!(task.password().as_deref(), Some("secret"));
    let cleared = task
        .runtime
        .block_on(task.secrets.clear(NodeSecret::TlsPkcs12Password));
    assert!(cleared.is_ok(), "{cleared:?}");
    assert_eq!(task.password(), None);
}
