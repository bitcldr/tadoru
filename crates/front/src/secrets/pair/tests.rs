//! A change of the PKCS #12 file and its password in the secret task, with a real ledger, real
//! listeners and the preflight of the save of the pair, which reads the new file with the stage.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use api::node_secrets::{Pkcs12Done, Pkcs12Failed};
use tadoru_core::{NodeSecret, Secret};

use super::*;
use crate::certificates::testing::{fixture, placed};
use crate::secrets::files::hooks::When;
use crate::secrets::hold::tests::{Task, payload};
use crate::secrets::{Failure, Step};

impl Task {
    fn pair(&self, file: &Path, password: &str) -> Result<Pkcs12Done, Pkcs12Failed> {
        self.pair_with(file, password, None, Duration::from_secs(20))
    }

    fn pair_with(
        &self,
        file: &Path,
        password: &str,
        against: Option<config::Against>,
        wait: Duration,
    ) -> Result<Pkcs12Done, Pkcs12Failed> {
        let ask = PairAsk {
            file: file.to_owned(),
            password: Secret::new(password),
            payload: payload(file),
            origin: tadoru_core::ChangeOrigin::Api {
                user: String::from("tester"),
            },
            authority: config::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            caller: String::from("account-1"),
            against,
            deadline: Instant::now() + wait,
        };
        self.runtime.block_on(self.secrets.pkcs12(ask))
    }
}

/// A pair whose save lands: file B and password B are in force in one revision, no stage is left,
/// and the answer names the revision and the command. Break: end the pair with a removal.
#[test]
fn a_pair_puts_the_file_and_its_password_in_force_together() {
    let task = Task::new();
    let b = task.p12("b.p12", "p256-other.p12");
    let before = task.current();
    let done = task.pair(&b, "other").unwrap();
    assert_eq!(done.revision.value(), before + 1);
    assert!(done.command.is_some());
    assert_eq!(task.current(), done.revision.value());
    assert_eq!(task.password().as_deref(), Some("other"));
    assert_eq!(task.stage_names(), Vec::<String>::new());
}

/// A wrong password, a file that is not PKCS #12, and a file of mode 0644 are refused with words
/// that name `tls_pkcs12_file`, before any write and any save. Break: stage before the try.
#[test]
fn a_file_that_does_not_open_with_the_password_changes_nothing() {
    let task = Task::new();
    let b = task.p12("b.p12", "p256-other.p12");
    let pem = task.p12("b.crt", "p256.crt");
    let loose = placed(
        task.dir.path(),
        "loose.p12",
        &fixture("p256-other.p12"),
        0o644,
    );
    let before = task.current();
    for (file, password) in [(&b, "wrong"), (&pem, "other"), (&loose, "other")] {
        let Err(Pkcs12Failed::Refused(words)) = task.pair(file, password) else {
            panic!("not refused: {}", file.display());
        };
        assert!(words.contains("tls_pkcs12_file"), "{words}");
        assert!(
            !words.contains("other"),
            "a refusal holds no password: {words}"
        );
    }
    assert_eq!(task.current(), before);
    assert_eq!(task.password().as_deref(), Some("secret"));
    assert_eq!(task.stage_names(), Vec::<String>::new());
}

/// A FIFO, a directory and a link to a FIFO at the path are refused as no regular file at once,
/// with no lock taken: a backup that holds the share is not waited for. Break: open the path with
/// no `O_NONBLOCK` in `pkcs12_kind` (the test then waits for its deadline).
// rustix has no `mknodat` on macOS.
#[cfg(not(target_os = "macos"))]
#[test]
fn a_path_that_is_no_regular_file_is_refused_with_no_wait() {
    let task = Task::new();
    let fifo = task.dir.path().join("fifo.p12");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let link = task.dir.path().join("link.p12");
    std::os::unix::fs::symlink(&fifo, &link).unwrap();
    let share = state::prune_lock::PruneLock::share(&task.state_root()).unwrap();
    for path in [fifo.clone(), task.dir.path().to_path_buf(), link] {
        let started = Instant::now();
        let Err(Pkcs12Failed::Refused(words)) = task.pair(&path, "other") else {
            panic!("not refused: {}", path.display());
        };
        assert!(words.contains("not a regular file"), "{words}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }
    drop(share);
}

/// The same file and password again, by its path and by another path of it, answers the revision
/// in force with no change. With a stale tag it answers `pkcs12-in-place`, and with another
/// password `pkcs12-same-file`. Break: compare the paths as text in `judge_same`.
#[test]
fn the_file_in_force_with_its_password_is_a_pair_that_landed() {
    let task = Task::new();
    let before = task.current();
    let done = task.pair(&task.a, "secret").unwrap();
    assert_eq!((done.revision.value(), done.command), (before, None));
    let other_path = task.dir.path().join("again.p12");
    std::fs::hard_link(&task.a, &other_path).unwrap();
    assert_eq!(
        task.pair(&other_path, "secret").unwrap().revision.value(),
        before
    );
    let stale = config::Against {
        tags: vec![config::RecordTag::of(
            tadoru_core::Revision::new(1),
            &[0; 32],
        )],
        said: String::from("revision 1"),
        named_strong: true,
    };
    assert!(matches!(
        task.pair_with(&task.a, "secret", Some(stale), Duration::from_secs(20)),
        Err(Pkcs12Failed::InPlace { revision }) if revision.value() == before
    ));
    assert!(matches!(
        task.pair(&task.a, "other"),
        Err(Pkcs12Failed::SameFile)
    ));
    assert_eq!(task.current(), before);
}

/// A stale `If-Match` on another file refuses before anything is written. Break: hand the submit
/// the tag and write the stage first.
#[test]
fn a_stale_tag_writes_nothing() {
    let task = Task::new();
    let b = task.p12("b.p12", "p256-other.p12");
    let stale = config::Against {
        tags: vec![config::RecordTag::of(
            tadoru_core::Revision::new(1),
            &[0; 32],
        )],
        said: String::from("revision 1"),
        named_strong: true,
    };
    let answer = task.pair_with(&b, "other", Some(stale), Duration::from_secs(20));
    assert!(
        matches!(
            answer,
            Err(Pkcs12Failed::Command(config::CommandError::Stale { .. }))
        ),
        "{answer:?}"
    );
    assert_eq!(task.stage_names(), Vec::<String>::new());
    assert_eq!(task.password().as_deref(), Some("secret"));
}

/// A stage whose sync fails is removed, and nothing is submitted. Break: submit after a failed
/// sync.
#[test]
fn a_stage_that_does_not_sync_submits_nothing() {
    let task = Task::new();
    let b = task.p12("b.p12", "p256-other.p12");
    let before = task.current();
    task.files.faults.fail(Step::SyncRoot, When::Before);
    assert!(matches!(
        task.pair(&b, "other"),
        Err(Pkcs12Failed::Unwritten)
    ));
    task.files.faults.clear();
    assert_eq!(task.current(), before);
    assert_eq!(task.stage_names(), Vec::<String>::new());
}

/// Another save that lands between the check and the submit makes the submit answer `Moved`: the
/// stage goes, and nothing changes. Break: submit with no base (`submit` in place of `submit_on`).
#[test]
fn a_revision_after_the_check_moves_the_pair() {
    let manager = Arc::new(std::sync::OnceLock::<Arc<config::ConfigManager>>::new());
    let of = Arc::clone(&manager);
    // After the write of the stage, which holds the lock of the applier.
    let save = move || {
        let beside = config::Command {
            id: config::CommandId::new("beside").unwrap(),
            origin: tadoru_core::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: config::Payload::Set {
                path: PathBuf::from("server.toml"),
                setting: String::from("max_retries"),
                value: String::from("4"),
            },
        };
        (of.get().unwrap())
            .submit(beside, tadoru_core::UnixSeconds::new(160))
            .unwrap();
    };
    let task = hooked(Some(Arc::new(save)), None);
    manager.set(Arc::clone(&task.manager)).ok().unwrap();
    let b = task.p12("b.p12", "p256-other.p12");
    let answer = task.pair(&b, "other");
    assert!(
        matches!(
            answer,
            Err(Pkcs12Failed::Command(config::CommandError::Moved { .. }))
        ),
        "{answer:?}"
    );
    assert_eq!(task.stage_names(), Vec::<String>::new());
    assert_eq!(task.password().as_deref(), Some("secret"));
}

/// A stage that a settle keeps stops a second pair and a write of the password alone, and neither
/// changes a file. Break: write the new stage over the kept one.
#[test]
fn a_kept_stage_stops_a_second_pair_and_a_write_alone() {
    let task = Task::new();
    let b = task.p12("b.p12", "p256-other.p12");
    // A stage of a command that is still `received`: the save stopped in its preflight.
    let record = crate::secrets::stage::Record {
        transaction: crate::secrets::Transaction::new(),
        command: config::CommandId::new("crashed").unwrap(),
        path: b.clone(),
    };
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        task.manager.submit(
            config::Command {
                id: record.command.clone(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: payload(&b),
            },
            tadoru_core::UnixSeconds::new(170),
        )
    }));
    assert!(crashed.is_err());
    task.files
        .write_stage(&record, &Secret::new("other"))
        .unwrap();
    let names = task.stage_names();
    assert!(matches!(
        task.pair(&b, "other"),
        Err(Pkcs12Failed::Pending(_))
    ));
    let written = task.runtime.block_on(
        task.secrets
            .write(NodeSecret::TlsPkcs12Password, Secret::new("other")),
    );
    assert!(matches!(written, Err(Failure::Pending(_))), "{written:?}");
    assert_eq!(task.stage_names(), names);
    assert_eq!(task.password().as_deref(), Some("secret"));
}

/// A pair and a write alone wait while a change of signed zones is not at its end: the pair is
/// refused as any change of the configuration, the write is `Pending` with the words of the change,
/// and no name of a stage, no password and no revision changes. After that end the pair lands.
/// Break: any refusal of the applier taken as a stop.
#[cfg(debug_assertions)]
#[test]
fn a_change_of_signed_zones_holds_the_password() {
    let task = Task::new();
    let b = task.p12("b.p12", "p256-other.p12");
    let before = task.current();
    let open = config::CommandId::new("signs").unwrap();
    config::open_change_for_tests(&task.manager, &open, true);
    let pair = task.pair(&b, "other");
    assert!(
        matches!(
            pair,
            Err(Pkcs12Failed::Command(
                config::CommandError::NotSettled { .. }
            ))
        ),
        "{pair:?}"
    );
    let written = task.runtime.block_on(
        task.secrets
            .write(NodeSecret::TlsPkcs12Password, Secret::new("other")),
    );
    let Err(Failure::Pending(words)) = written else {
        panic!("the write did not wait: {written:?}");
    };
    assert!(words.contains("change signs of signed zones"), "{words}");
    assert_eq!(task.stage_names(), Vec::<String>::new());
    assert_eq!(task.password().as_deref(), Some("secret"));
    assert_eq!(task.current(), before);
    config::open_change_for_tests(&task.manager, &open, false);
    task.pair(&b, "other").unwrap();
    assert_eq!(task.password().as_deref(), Some("other"));
}

/// A change of signed zones that opens after the pair judged its file and before the write of the
/// stage: the pair is refused, no name of a stage is on the disk, and the password stays. After the
/// end of the change the pair lands. Break: write the stage with no gate.
#[cfg(debug_assertions)]
#[test]
fn a_change_that_opens_before_the_stage_leaves_no_stage() {
    let open = config::CommandId::new("signs").unwrap();
    let manager = Arc::new(std::sync::OnceLock::<Arc<config::ConfigManager>>::new());
    let (of, name) = (Arc::clone(&manager), open.clone());
    let once = std::sync::atomic::AtomicBool::new(false);
    let task = Task::with(Duration::from_secs(30), |_, inner| {
        inner.pair_hooks.before_stage = Some(Arc::new(move || {
            if !once.swap(true, std::sync::atomic::Ordering::SeqCst) {
                config::open_change_for_tests(of.get().unwrap(), &name, true);
            }
        }));
    });
    manager.set(Arc::clone(&task.manager)).ok().unwrap();
    let b = task.p12("b.p12", "p256-other.p12");
    let before = task.current();
    let pair = task.pair(&b, "other");
    assert!(
        matches!(
            pair,
            Err(Pkcs12Failed::Command(
                config::CommandError::NotSettled { .. }
            ))
        ),
        "{pair:?}"
    );
    assert_eq!(task.stage_names(), Vec::<String>::new());
    assert_eq!(task.password().as_deref(), Some("secret"));
    assert_eq!(task.current(), before);
    config::open_change_for_tests(&task.manager, &open, false);
    task.pair(&b, "other").unwrap();
    assert_eq!(task.password().as_deref(), Some("other"));
}

/// The change opens at the same point, and then the server stops: the pair is refused, and no name
/// of a stage, no password and no revision changes. Break: a closed applier writes the stage with
/// no look at the change.
#[cfg(debug_assertions)]
#[test]
fn a_stop_under_an_open_change_leaves_no_stage() {
    let manager = Arc::new(std::sync::OnceLock::<Arc<config::ConfigManager>>::new());
    let of = Arc::clone(&manager);
    let task = Task::with(Duration::from_secs(30), |_, inner| {
        inner.pair_hooks.before_stage = Some(Arc::new(move || {
            let manager = of.get().unwrap();
            let open = config::CommandId::new("signs").unwrap();
            config::open_change_for_tests(manager, &open, true);
            manager.close();
        }));
    });
    manager.set(Arc::clone(&task.manager)).ok().unwrap();
    let b = task.p12("b.p12", "p256-other.p12");
    let before = task.current();
    let pair = task.pair(&b, "other");
    assert!(
        matches!(
            pair,
            Err(Pkcs12Failed::Command(
                config::CommandError::NotSettled { .. }
            ))
        ),
        "{pair:?}"
    );
    assert_eq!(task.stage_names(), Vec::<String>::new());
    assert_eq!(task.password().as_deref(), Some("secret"));
    assert_eq!(task.current(), before);
}

/// Another writer holds the applier from before the write of the stage until past the deadline of
/// the pair: the pair is `Busy`, and no name of a stage, no password and no revision changes. Break:
/// no look at the deadline under the lock.
#[test]
fn a_pair_that_gets_the_lock_past_its_deadline_writes_nothing() {
    const WAIT: Duration = Duration::from_secs(5);
    let manager = Arc::new(std::sync::OnceLock::<(Arc<config::ConfigManager>, Instant)>::new());
    let of = Arc::clone(&manager);
    let (ended, end) = std::sync::mpsc::channel();
    let task = Task::with(Duration::from_secs(30), |_, inner| {
        inner.pair_hooks.before_stage = Some(Arc::new(move || {
            let (manager, until) = of.get().unwrap().clone();
            let (holds, held) = std::sync::mpsc::channel();
            let ended = ended.clone();
            std::thread::spawn(move || {
                let pass = config::command::Transactions::of(&manager).stage(|| {
                    holds.send(()).unwrap();
                    std::thread::sleep(until.saturating_duration_since(Instant::now()));
                });
                ended.send(pass.is_ok()).unwrap();
            });
            held.recv().unwrap();
        }));
    });
    let b = task.p12("b.p12", "p256-other.p12");
    let before = task.current();
    let until = Instant::now() + WAIT + Duration::from_millis(500);
    manager
        .set((Arc::clone(&task.manager), until))
        .ok()
        .unwrap();
    let pair = task.pair_with(&b, "other", None, WAIT);
    assert!(matches!(pair, Err(Pkcs12Failed::Busy)), "{pair:?}");
    assert!(end.recv().unwrap(), "the other writer held the lock");
    assert_eq!(task.stage_names(), Vec::<String>::new());
    assert_eq!(task.password().as_deref(), Some("secret"));
    assert_eq!(task.current(), before);
}

/// A backup that holds the share of `prune.lock` for the whole wait makes the pair refuse as busy,
/// in time, and nothing changes. Break: take no lock in the pair.
#[test]
fn a_pair_waits_for_a_backup_within_its_deadline() {
    let task = Task::new();
    let b = task.p12("b.p12", "p256-other.p12");
    let share = state::prune_lock::PruneLock::share(&task.state_root()).unwrap();
    let started = Instant::now();
    let answer = task.pair_with(&b, "other", None, Duration::from_secs(3));
    assert!(matches!(answer, Err(Pkcs12Failed::Busy)), "{answer:?}");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(task.stage_names(), Vec::<String>::new());
    drop(share);
    assert!(task.pair(&b, "other").is_ok());
}

/// A missing `prune.lock` refuses a pair and a write of the password alone in a running server,
/// and nothing is written. Break: go on with no lock at `Missing` in `take_prune_lock`.
#[test]
fn a_missing_lock_refuses_in_the_server() {
    let task = Task::new();
    let b = task.p12("b.p12", "p256-other.p12");
    std::fs::remove_file(task.state_root().join(state::prune_lock::FILE)).unwrap();
    assert!(matches!(
        task.pair(&b, "other"),
        Err(Pkcs12Failed::LockMissing)
    ));
    let written = task.runtime.block_on(
        task.secrets
            .write(NodeSecret::TlsPkcs12Password, Secret::new("other")),
    );
    assert!(matches!(written, Err(Failure::LockMissing)), "{written:?}");
    assert_eq!(task.password().as_deref(), Some("secret"));
}

/// Twelve pairs in a row keep no more generations than the chain of a save: the end of each pair
/// deletes the old generations, which its own save skipped because the pair held `prune.lock`.
/// Break: run no delete at the end of a pair (pass no hold to the end).
#[test]
fn pairs_in_a_row_keep_the_generations_of_a_save() {
    let task = Task::new();
    let files = [
        task.p12("b.p12", "p256-other.p12"),
        task.p12("c.p12", "p256.p12"),
    ];
    for at in 0..12 {
        let (file, password) = match at % 2 {
            0 => (&files[0], "other"),
            _ => (&files[1], "secret"),
        };
        task.pair(file, password).unwrap();
    }
    let kept = task.manager.generations().revisions().len();
    assert!(kept <= 11, "{kept} generations");
}

/// The timer finishes a promote whose syncs failed, and then a revision of another PKCS #12 file
/// passes its preflight. Break: no timer arm in `run`.
#[test]
fn the_timer_finishes_an_unfinished_promote() {
    let task = Task::every(Duration::from_millis(200));
    let b = task.p12("b.p12", "p256-other.p12");
    task.files.faults.fail(Step::SyncUnlinked, When::Before);
    let answer = task.pair(&b, "other");
    assert!(
        matches!(answer, Err(Pkcs12Failed::Uncertain { .. })),
        "{answer:?}"
    );
    assert!(task.book.load().staging.kept());
    task.files.faults.clear();
    let until = Instant::now() + Duration::from_secs(10);
    while task.book.load().staging.kept() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !task.book.load().staging.kept(),
        "the timer did not finish it"
    );
    assert!(task.pair(&task.a, "secret").is_ok());
}

/// A task whose pair runs `after_stage` once the book holds its stage, before the submit, and
/// `after_submit` after the submit, before the end.
fn hooked(
    after_stage: Option<Arc<dyn Fn() + Send + Sync>>,
    after_submit: Option<Arc<dyn Fn() + Send + Sync>>,
) -> Task {
    Task::with(Duration::from_secs(30), |_, inner| {
        inner.pair_hooks = super::Hooks {
            after_stage,
            after_submit,
            ..super::Hooks::default()
        };
    })
}

/// A FIFO with no writer at `path`. rustix has no `mknodat` on macOS.
#[cfg(not(target_os = "macos"))]
fn fifo_at(path: &Path) {
    rustix::fs::mknodat(
        rustix::fs::CWD,
        path,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
}

/// The file at the path of a pair, swapped after its try and its stage by another regular file of
/// the same bytes, then by a FIFO with no writer: the save of the pair reads the descriptor of the
/// try, finds that the path no longer names that file, and refuses it with words that name
/// `tls_pkcs12_file`, in time. The stage goes, and the password of before stays. Break: leave the
/// compare of the device and the inode out of the read of the save.
#[test]
fn a_file_swapped_after_its_try_is_refused_by_its_save() {
    for fifo in [
        false,
        #[cfg(not(target_os = "macos"))]
        true,
    ] {
        let swapped = Arc::new(std::sync::Mutex::new(None::<PathBuf>));
        let at = Arc::clone(&swapped);
        let task = hooked(
            Some(Arc::new(move || {
                let Some(path) = at.lock().unwrap().take() else {
                    return;
                };
                let bytes = std::fs::read(&path).unwrap();
                std::fs::remove_file(&path).unwrap();
                match fifo {
                    #[cfg(not(target_os = "macos"))]
                    true => fifo_at(&path),
                    #[cfg(target_os = "macos")]
                    true => unreachable!("no case here has a FIFO"),
                    false => {
                        placed(path.parent().unwrap(), "b.p12", &bytes, 0o600);
                    }
                }
            })),
            None,
        );
        let b = task.p12("b.p12", "p256-other.p12");
        *swapped.lock().unwrap() = Some(b.clone());
        let before = task.current();
        let started = Instant::now();
        let answer = task.pair(&b, "other");
        let Err(Pkcs12Failed::Command(refused)) = &answer else {
            panic!("not refused ({fifo}): {answer:?}");
        };
        let words = refused.to_string();
        assert!(
            words.contains("tls_pkcs12_file") && words.contains("no longer the file"),
            "{words}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(task.current(), before);
        assert_eq!(task.stage_names(), Vec::<String>::new());
        assert_eq!(task.password().as_deref(), Some("secret"));
    }
}

/// The file in force turned into a FIFO with no writer by hand: the check of the same file reads
/// its device and inode alone and never opens it, so a pair of another file lands in time, and a
/// save right after it lands too. Break: count a path whose identity differs as the same file.
#[cfg(not(target_os = "macos"))]
#[test]
fn a_fifo_in_place_of_the_file_in_force_holds_up_nothing() {
    let task = Task::new();
    let b = task.p12("b.p12", "p256-other.p12");
    std::fs::remove_file(&task.a).unwrap();
    fifo_at(&task.a);
    let started = Instant::now();
    let done = task.pair(&b, "other").unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(task.current(), done.revision.value());
    let beside = config::Command {
        id: config::CommandId::new("after").unwrap(),
        origin: tadoru_core::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::Set {
            path: PathBuf::from("server.toml"),
            setting: String::from("max_retries"),
            value: String::from("4"),
        },
    };
    assert!(
        task.manager
            .submit(beside, tadoru_core::UnixSeconds::new(190))
            .is_ok()
    );
}

/// The pair syncs the file that it tried, and each directory of its path up to the root, before
/// it writes anything. Break: leave the call of `make_durable` out of the pair.
#[test]
fn a_pair_syncs_its_file_and_the_directories_of_its_path() {
    let task = Task::new();
    let b = task.p12("synced.p12", "p256-other.p12");
    task.pair(&b, "other").unwrap();
    assert!(crate::certificates::tests::was_synced(&b));
    assert!(crate::certificates::tests::was_synced(task.dir.path()));
    assert!(crate::certificates::tests::was_synced(
        task.dir.path().parent().unwrap()
    ));
}

/// A file in a directory of mode 0300, which the server can pass and not read, as a key directory
/// of mode 0710 is: the file syncs, the directory is skipped with a warning, the ones above it
/// sync, and the pair lands. Break: fail the change where a directory does not open.
#[test]
fn a_directory_that_does_not_read_holds_up_no_pair() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        return;
    }
    let task = Task::new();
    let keys = task.dir.path().join("keys");
    std::fs::create_dir(&keys).unwrap();
    let b = placed(&keys, "b.p12", &fixture("p256-other.p12"), 0o600);
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o300)).unwrap();
    let answer = task.pair(&b, "other");
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(answer.is_ok(), "{answer:?}");
    assert!(crate::certificates::tests::was_synced(&b));
    assert!(!crate::certificates::tests::was_synced(&keys));
    assert!(crate::certificates::tests::was_synced(task.dir.path()));
    assert_eq!(task.password().as_deref(), Some("other"));
}

/// The file at the path of a pair swapped after its save, by another regular file of the same
/// bytes, which opens with the staged password: the end does not open the path under the locks,
/// and keeps the stage, and the answer is uncertain. The password of before stays. Break: open
/// the path where it names another file than the descriptor of the pair.
#[test]
fn a_file_swapped_before_the_end_keeps_the_stage() {
    let swapped = Arc::new(std::sync::Mutex::new(None::<PathBuf>));
    let at = Arc::clone(&swapped);
    let task = hooked(
        None,
        Some(Arc::new(move || {
            let Some(path) = at.lock().unwrap().take() else {
                return;
            };
            let bytes = std::fs::read(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            placed(path.parent().unwrap(), "b.p12", &bytes, 0o600);
        })),
    );
    let b = task.p12("b.p12", "p256-other.p12");
    *swapped.lock().unwrap() = Some(b.clone());
    let answer = task.pair(&b, "other");
    assert!(
        matches!(answer, Err(Pkcs12Failed::Uncertain { command: Some(_) })),
        "{answer:?}"
    );
    assert_eq!(task.stage_names().len(), 2);
    assert_eq!(task.password().as_deref(), Some("secret"));
}

/// A revision of another setting lands between the save of a pair and its end, where the new file
/// opens with the password in place too: its preflight passes, the end promotes for that later
/// revision, and the answer names it. Break: promote for the revision of the command and not of
/// the pointer.
#[test]
fn a_later_revision_of_the_file_of_the_pair_is_the_one_answered() {
    let beside = Arc::new(std::sync::Mutex::new(None::<Arc<config::ConfigManager>>));
    let at = Arc::clone(&beside);
    let task = hooked(
        None,
        Some(Arc::new(move || {
            let Some(manager) = at.lock().unwrap().take() else {
                return;
            };
            let other = config::Command {
                id: config::CommandId::new("later").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Set {
                    path: PathBuf::from("server.toml"),
                    setting: String::from("max_retries"),
                    value: String::from("4"),
                },
            };
            manager
                .submit(other, tadoru_core::UnixSeconds::new(210))
                .unwrap();
        })),
    );
    *beside.lock().unwrap() = Some(Arc::clone(&task.manager));
    // The same chain under the same password, at a new path.
    let b = task.p12("b.p12", "p256.p12");
    let before = task.current();
    let done = task.pair(&b, "secret").unwrap();
    assert_eq!(done.revision.value(), before + 2);
    assert_eq!(task.current(), before + 2);
    assert_eq!(task.stage_names(), Vec::<String>::new());
}

/// A close of the applier after the stage is written, as a stop of the server: the submit and the
/// end answer that the applier stops, so whether the command lands is not known. The answer names
/// the command, and the stage stays for the next start. Break: answer `Stopping` once the stage is
/// written.
#[test]
fn a_stop_of_the_applier_after_the_stage_keeps_it_and_is_uncertain() {
    let closing = Arc::new(std::sync::Mutex::new(None::<Arc<config::ConfigManager>>));
    let at = Arc::clone(&closing);
    let task = hooked(
        Some(Arc::new(move || {
            if let Some(manager) = at.lock().unwrap().take() {
                manager.close();
            }
        })),
        None,
    );
    *closing.lock().unwrap() = Some(Arc::clone(&task.manager));
    let b = task.p12("b.p12", "p256-other.p12");
    let answer = task.pair(&b, "other");
    assert!(
        matches!(answer, Err(Pkcs12Failed::Uncertain { command: Some(_) })),
        "{answer:?}"
    );
    assert_eq!(task.stage_names().len(), 2);
    assert_eq!(task.password().as_deref(), Some("secret"));
}

/// A pointer that does not read at the check of the same file: nothing is written yet, so the
/// answer is that nothing changed. Break: answer `Uncertain` there.
#[test]
fn a_pointer_that_does_not_read_writes_nothing() {
    let task = Task::new();
    let b = task.p12("b.p12", "p256-other.p12");
    std::fs::write(
        task.state_root().join("generations/current"),
        "not a revision\n",
    )
    .unwrap();
    let answer = task.pair(&b, "other");
    assert!(matches!(answer, Err(Pkcs12Failed::Unwritten)), "{answer:?}");
    assert_eq!(task.stage_names(), Vec::<String>::new());
    assert_eq!(task.password().as_deref(), Some("secret"));
}

/// A revision that takes the file of the pair out lands between the save of the pair and its end:
/// the end removes the stage, and the answer says that the pair was superseded. Before the end, a
/// revision of another setting is refused, because its preflight reads the new file with the
/// password in place. Break: answer the revision of the pair where the end removed its stage as
/// superseded.
#[test]
fn a_revision_between_the_save_and_the_end_supersedes_the_pair() {
    let beside = Arc::new(std::sync::Mutex::new(
        None::<(Arc<config::ConfigManager>, PathBuf)>,
    ));
    let refused = Arc::new(std::sync::Mutex::new(None));
    let (at, seen) = (Arc::clone(&beside), Arc::clone(&refused));
    let task = hooked(
        None,
        Some(Arc::new(move || {
            let Some((manager, a)) = at.lock().unwrap().take() else {
                return;
            };
            let other = config::Command {
                id: config::CommandId::new("other-setting").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Set {
                    path: PathBuf::from("server.toml"),
                    setting: String::from("max_retries"),
                    value: String::from("4"),
                },
            };
            *seen.lock().unwrap() = Some(
                manager
                    .submit(other, tadoru_core::UnixSeconds::new(200))
                    .is_err(),
            );
            let back = config::Command {
                id: config::CommandId::new("back-to-a").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: payload(&a),
            };
            manager
                .submit(back, tadoru_core::UnixSeconds::new(201))
                .unwrap();
        })),
    );
    *beside.lock().unwrap() = Some((Arc::clone(&task.manager), task.a.clone()));
    let b = task.p12("b.p12", "p256-other.p12");
    let answer = task.pair(&b, "other");
    assert!(
        matches!(
            answer,
            Err(Pkcs12Failed::Superseded {
                file_changed: false
            })
        ),
        "{answer:?}"
    );
    assert_eq!(*refused.lock().unwrap(), Some(true));
    assert_eq!(task.stage_names(), Vec::<String>::new());
    assert_eq!(task.password().as_deref(), Some("secret"));
}

/// A save whose write of `activated` fails after its revision came into force leaves its row
/// `staged`: the end keeps the stage, which the next settle promotes, and the answer is uncertain
/// and names the command. Break: remove a stage whose row is `staged`.
// The fault of the ledger is a hook that a build with debug assertions alone holds.
#[cfg(debug_assertions)]
#[test]
fn a_save_whose_row_stays_staged_keeps_the_stage() {
    let task = Task::new();
    let b = task.p12("b.p12", "p256-other.p12");
    // The ledger of the same state root, by its path, as the fault keys it.
    state::control::ControlStore::open_read_only(&task.state_root())
        .unwrap()
        .fail_next_activation_for_tests();
    let answer = task.pair(&b, "other");
    assert!(
        matches!(answer, Err(Pkcs12Failed::Uncertain { command: Some(_) })),
        "{answer:?}"
    );
    assert_eq!(task.stage_names().len(), 2);
    assert_eq!(task.password().as_deref(), Some("secret"));
}
