//! The secret task over a real directory: the generations, the hook, the three results, the stop,
//! the health, and no value in any answer or log line.

use std::path::Path;
use std::sync::Mutex;

use tadoru_core::ReloadFailure;

use super::files::hooks::When;
use super::files::{Cause, Step};
use super::*;

mod proxy;

/// The hook of a test: what a try and a reload answer, and each call, in order.
#[derive(Default)]
pub(crate) struct Script {
    pub(super) refuse: Mutex<Option<Refusal>>,
    panic: Mutex<bool>,
    pub(super) reload: Mutex<Option<Reload>>,
    tries: Mutex<Vec<Option<String>>>,
    reloads: Mutex<Vec<(NodeSecret, u64)>>,
}

impl Script {
    pub(super) fn tried(&self, candidate: Option<&Secret>) -> Result<(), Refusal> {
        let panic = *self.panic.lock().unwrap();
        assert!(!panic, "a test asked the hook to panic");
        self.tries
            .lock()
            .unwrap()
            .push(candidate.map(|value| value.expose().to_owned()));
        match *self.refuse.lock().unwrap() {
            Some(refusal) => Err(refusal),
            None => Ok(()),
        }
    }

    pub(super) fn reloaded(&self, secret: NodeSecret, generation: u64) -> Reload {
        self.reloads.lock().unwrap().push((secret, generation));
        self.reload.lock().unwrap().unwrap_or(Reload::None)
    }

    fn tries(&self) -> Vec<Option<String>> {
        self.tries.lock().unwrap().clone()
    }

    fn reloads(&self) -> Vec<(NodeSecret, u64)> {
        self.reloads.lock().unwrap().clone()
    }
}

const SECRET: NodeSecret = NodeSecret::TlsPkcs12Password;

/// A task over `root`, with the script of a test as its hook. The tests of the routes use it too.
pub(super) struct Running {
    pub(super) secrets: Secrets,
    pub(super) stopper: Stopper,
    health: Arc<ArcSwap<Vec<SecretProblem>>>,
    pub(super) files: Files,
    pub(super) script: Arc<Script>,
}

/// What a test runs inside a change: between its try and the write of its file, and between the
/// commit of the book and its reload. Each runs on the blocking thread of the change.
#[derive(Clone, Default)]
pub(crate) struct Hooks {
    pub(crate) after_try: Option<Arc<dyn Fn() + Send + Sync>>,
    pub(crate) after_commit: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Hooks {
    pub(super) fn after_try(&self) {
        if let Some(hook) = &self.after_try {
            hook();
        }
    }

    pub(super) fn after_commit(&self) {
        if let Some(hook) = &self.after_commit {
            hook();
        }
    }
}

pub(super) fn started(root: &Path) -> Running {
    let files = Files::new(root.to_owned());
    let script = Arc::new(Script::default());
    let book = open(&files);
    // What the start reached is not a step of a change.
    files.faults.clear();
    let hook = Arc::clone(&script);
    let (secrets, stopper, health) = spawn_with(
        &tokio::runtime::Handle::current(),
        files.clone(),
        Arc::new(SecretBook::new(book)),
        |inner| inner.script = Some(hook),
    );
    Running {
        secrets,
        stopper,
        health,
        files,
        script,
    }
}

/// [`started`] with the handles of the run over `routes`, the routes of the revision in force,
/// and no script, so the real reader of `outbound_proxy_password` answers. The script of the
/// result is never asked.
pub(super) fn started_proxied(root: &Path, routes: &tadoru_core::Routes) -> Running {
    let files = Files::new(root.to_owned());
    let book = open(&files);
    let ways = crate::outbound_ways::Ways::new(&book.entry(NodeSecret::OutboundProxyPassword).held);
    ways.set_routes(routes);
    files.faults.clear();
    let (secrets, stopper, health) = spawn(
        &tokio::runtime::Handle::current(),
        files.clone(),
        Arc::new(SecretBook::new(book)),
        (None, Some(ways)),
        tsig::TsigServed::of(tsig::Held::Unset),
    );
    Running {
        secrets,
        stopper,
        health,
        files,
        script: Arc::default(),
    }
}

fn entry(running: &Running) -> Entry {
    running.secrets.book().load().entry(SECRET).clone()
}

fn value(entry: &Entry) -> Option<String> {
    match &entry.held {
        Held::Set { value, .. } => Some(value.expose().to_owned()),
        _ => None,
    }
}

pub(super) fn on_disk(root: &Path) -> Option<Vec<u8>> {
    std::fs::read(root.join("secrets/node/tls_pkcs12_password")).ok()
}

fn put(root: &Path, bytes: &[u8], mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    let node = root.join("secrets/node");
    std::fs::create_dir_all(&node).unwrap();
    for directory in [root.join("secrets"), node.clone()] {
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let file = node.join("tls_pkcs12_password");
    std::fs::write(&file, bytes).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn injected(step: Step) -> Failed {
    Failed {
        step,
        cause: Cause::System(Some(files::hooks::INJECTED)),
    }
}

/// A write moves the generation of its name and puts the value in place, a clear moves it again,
/// and a clear of a secret that is not set moves nothing, tries nothing and reloads nothing.
/// Break: move the generation at every clear, or try the hook before the look of a clear.
#[tokio::test]
async fn each_committed_change_moves_its_generation_and_reloads() {
    let dir = tempfile::tempdir().unwrap();
    let running = started(dir.path());
    assert_eq!(entry(&running).generation, 0);
    let written = running.secrets.write(SECRET, Secret::new("first")).await;
    assert_eq!(
        written,
        Ok(Done::Committed {
            reload: Reload::None
        })
    );
    assert_eq!(
        (entry(&running).generation, value(&entry(&running))),
        (1, Some("first".into()))
    );

    let cleared = running.secrets.clear(SECRET).await;
    assert_eq!(
        cleared,
        Ok(Done::Committed {
            reload: Reload::None
        })
    );
    assert_eq!(entry(&running).generation, 2);
    assert!(matches!(entry(&running).held, Held::Unset));
    assert_eq!(running.script.tries(), vec![Some("first".into()), None]);
    assert_eq!(running.script.reloads(), vec![(SECRET, 1), (SECRET, 2)]);

    // Nothing to clear: even a hook that refuses everything is not asked.
    *running.script.refuse.lock().unwrap() = Some(Refusal::DoesNotOpen);
    let again = running.secrets.clear(SECRET).await;
    assert_eq!(
        again,
        Ok(Done::Committed {
            reload: Reload::None
        })
    );
    assert_eq!(entry(&running).generation, 2);
    assert_eq!(running.script.tries().len(), 2);
    assert_eq!(running.script.reloads().len(), 2);
    running.stopper.stop().await;
}

/// A refusal of the hook comes before any work on the disk, for a write and for a clear, and the
/// clear tries the empty password.
/// Break: write the file before the try.
#[tokio::test]
async fn a_refusal_comes_before_any_change_on_the_disk() {
    let dir = tempfile::tempdir().unwrap();
    let running = started(dir.path());
    *running.script.refuse.lock().unwrap() = Some(Refusal::DoesNotOpen);
    let refused = running.secrets.write(SECRET, Secret::new("wrong")).await;
    assert_eq!(refused, Err(Failure::Refused(Refusal::DoesNotOpen)));
    assert!(
        running.files.faults.seen().is_empty(),
        "{:?}",
        running.files.faults.seen()
    );
    assert!(!dir.path().join("secrets").exists());
    assert_eq!(entry(&running).generation, 0);

    *running.script.refuse.lock().unwrap() = None;
    running
        .secrets
        .write(SECRET, Secret::new("right"))
        .await
        .unwrap();
    *running.script.refuse.lock().unwrap() = Some(Refusal::DoesNotOpen);
    running.files.faults.clear();
    let refused = running.secrets.clear(SECRET).await;
    assert_eq!(refused, Err(Failure::Refused(Refusal::DoesNotOpen)));
    assert_eq!(running.script.tries().last(), Some(&None));
    assert!(!running.files.faults.seen().contains(&Step::Remove));
    assert_eq!(on_disk(dir.path()).as_deref(), Some(&b"right"[..]));
    running.stopper.stop().await;
}

/// A sync that fails after the commit is uncertain, with the new value in place, its generation
/// moved and its reload run. A failure before the commit moves nothing and reloads nothing. A
/// failed reload keeps the committed value.
/// Break: reload only where the sync passed, or publish before the commit.
#[tokio::test]
async fn the_reload_follows_each_commit_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let running = started(dir.path());
    running.files.faults.fail(Step::SyncRoot, When::Before);
    let uncertain = running.secrets.write(SECRET, Secret::new("new")).await;
    assert_eq!(
        uncertain,
        Ok(Done::Uncertain {
            reload: Reload::None,
            failed: injected(Step::SyncRoot),
        })
    );
    assert_eq!(
        (entry(&running).generation, value(&entry(&running))),
        (1, Some("new".into()))
    );
    assert_eq!(running.script.reloads(), vec![(SECRET, 1)]);

    running.files.faults.clear();
    running.files.faults.fail(Step::Write, When::Before);
    let unwritten = running.secrets.write(SECRET, Secret::new("newer")).await;
    assert_eq!(unwritten, Err(Failure::Unwritten(injected(Step::Write))));
    assert_eq!(
        (entry(&running).generation, value(&entry(&running))),
        (1, Some("new".into()))
    );
    assert_eq!(running.script.reloads().len(), 1);
    assert_eq!(on_disk(dir.path()).as_deref(), Some(&b"new"[..]));

    running.files.faults.clear();
    *running.script.reload.lock().unwrap() = Some(Reload::Failed(ReloadFailure::Moved));
    let failed = running.secrets.write(SECRET, Secret::new("newest")).await;
    assert_eq!(
        failed,
        Ok(Done::Committed {
            reload: Reload::Failed(ReloadFailure::Moved)
        })
    );
    assert_eq!(value(&entry(&running)), Some("newest".into()));
    assert_eq!(on_disk(dir.path()).as_deref(), Some(&b"newest"[..]));
    running.stopper.stop().await;
}

/// A value that the rule refuses touches nothing.
/// Break: skip the check.
#[tokio::test]
async fn a_bad_value_touches_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let running = started(dir.path());
    let refused = running
        .secrets
        .write(SECRET, Secret::new("two\nlines"))
        .await;
    assert_eq!(refused, Err(Failure::BadValue(BadValue::LineBreak)));
    assert!(running.files.faults.seen().is_empty());
    assert!(running.script.tries().is_empty());
    assert!(!dir.path().join("secrets").exists());
    running.stopper.stop().await;
}

/// A clear of nothing whose sync fails is uncertain. A committed clear whose sync failed, retried,
/// syncs again and is done. A file removed by hand is a change for a clear.
/// Break: answer a clear of nothing as done whatever its sync.
#[tokio::test]
async fn a_clear_answers_from_its_sync() {
    let dir = tempfile::tempdir().unwrap();
    put(dir.path(), b"old", 0o600);
    let running = started(dir.path());
    running.files.faults.fail(Step::SyncNode, When::Before);
    let cleared = running.secrets.clear(SECRET).await;
    assert_eq!(
        cleared,
        Ok(Done::Uncertain {
            reload: Reload::None,
            failed: injected(Step::SyncNode),
        })
    );
    assert_eq!(entry(&running).generation, 1);
    let again = running.secrets.clear(SECRET).await;
    assert!(matches!(again, Ok(Done::Uncertain { .. })), "{again:?}");
    assert_eq!(
        entry(&running).generation,
        1,
        "nothing to clear the second time"
    );
    running.files.faults.clear();
    assert_eq!(
        running.secrets.clear(SECRET).await,
        Ok(Done::Committed {
            reload: Reload::None
        })
    );
    assert!(running.files.faults.seen().contains(&Step::SyncNode));

    running
        .secrets
        .write(SECRET, Secret::new("set"))
        .await
        .unwrap();
    std::fs::remove_file(dir.path().join("secrets/node/tls_pkcs12_password")).unwrap();
    running.secrets.clear(SECRET).await.unwrap();
    assert_eq!(entry(&running).generation, 3);
    assert!(matches!(entry(&running).held, Held::Unset));
    running.stopper.stop().await;
}

/// A change that ends unknown makes the name unreadable with `unsettled`, in the book and the
/// health. The next change reads the disk first, puts what it holds in place, and then commits.
/// Break: leave the book as it was after an unknown result.
#[tokio::test]
async fn an_unknown_result_unsettles_the_name_until_the_next_change_reads_the_disk() {
    let dir = tempfile::tempdir().unwrap();
    let running = started(dir.path());
    running.files.faults.fail(Step::Rename, When::After);
    running.files.faults.fail(Step::Look, When::Before);
    let unknown = running.secrets.write(SECRET, Secret::new("maybe")).await;
    assert_eq!(unknown, Err(Failure::Unknown(injected(Step::Rename))));
    let unsettled = entry(&running);
    assert!(matches!(
        unsettled.held,
        Held::Unreadable(SecretFault::Unsettled)
    ));
    assert_eq!(unsettled.generation, 1);
    assert_eq!(
        **running.health.load(),
        vec![SecretProblem {
            name: SECRET,
            fault: SecretFault::Unsettled
        }]
    );

    running.files.faults.clear();
    *running.script.refuse.lock().unwrap() = Some(Refusal::DoesNotOpen);
    let refused = running.secrets.write(SECRET, Secret::new("next")).await;
    assert_eq!(refused, Err(Failure::Refused(Refusal::DoesNotOpen)));
    // The rename had taken, and the read of the disk says so, before the try.
    assert_eq!(
        (entry(&running).generation, value(&entry(&running))),
        (2, Some("maybe".into()))
    );
    assert!(running.health.load().is_empty());
    assert_eq!(running.script.reloads(), vec![(SECRET, 1), (SECRET, 2)]);
    running.stopper.stop().await;
}

/// An unreadable secret at a start is in the health with its word, and a write puts it right. A
/// good file has no entry.
/// Break: publish no problem at the start.
#[tokio::test]
async fn an_unreadable_secret_is_in_the_health_until_a_write() {
    let dir = tempfile::tempdir().unwrap();
    put(dir.path(), b"old", 0o644);
    let running = started(dir.path());
    assert_eq!(
        **running.health.load(),
        vec![SecretProblem {
            name: SECRET,
            fault: SecretFault::WrongMode
        }]
    );
    running
        .secrets
        .write(SECRET, Secret::new("new"))
        .await
        .unwrap();
    assert!(running.health.load().is_empty());
    running.stopper.stop().await;

    // The control, through the spawn that the start calls.
    let dir = tempfile::tempdir().unwrap();
    put(dir.path(), b"old", 0o600);
    let files = Files::new(dir.path().to_owned());
    let book = open(&files);
    let (secrets, stopper, health) = spawn(
        &tokio::runtime::Handle::current(),
        files,
        Arc::new(SecretBook::new(book)),
        (None, None),
        tsig::TsigServed::of(tsig::Held::Unset),
    );
    assert!(health.load().is_empty());
    assert_eq!(
        value(secrets.book().load().entry(SECRET)),
        Some("old".into())
    );
    stopper.stop().await;
}

/// The stop waits for the file work of the change in progress, refuses the change that waits
/// behind it and every change after, and a change whose caller went away still finishes. Each wait
/// has a deadline, and the hold opens whatever happens to the test.
/// Break: end the loop without waiting for the blocking work, or drop the asks that wait.
#[tokio::test]
async fn the_stop_waits_for_the_change_in_progress_and_refuses_the_rest() {
    /// Opens the hold when it drops, so a failed assert does not leave a blocking thread waiting.
    struct Release(Option<std::sync::mpsc::Sender<()>>);
    impl Drop for Release {
        fn drop(&mut self) {
            if let Some(release) = self.0.take() {
                let _ = release.send(());
            }
        }
    }
    const DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);
    let dir = tempfile::tempdir().unwrap();
    let running = started(dir.path());
    let (reached, release) = running.files.faults.hold(Step::Write);
    let release = Release(Some(release));
    let writer = running.secrets.clone();
    // Its caller goes away while the write is held.
    let abandoned = tokio::spawn(async move { writer.write(SECRET, Secret::new("held")).await });
    tokio::time::timeout(DEADLINE, reached)
        .await
        .expect("the write reached its hold")
        .unwrap();
    abandoned.abort();
    let (reply, waiting) = oneshot::channel();
    running
        .secrets
        .asks
        .try_send(Ask::Node(NodeAsk::Write {
            secret: SECRET,
            value: Secret::new("queued"),
            deadline: None,
            reply,
        }))
        .unwrap_or_else(|_| panic!("the channel takes it"));

    let Running {
        secrets, stopper, ..
    } = running;
    let mut stopping = std::pin::pin!(stopper.stop());
    // The task runs between the polls, so a loop that saw the stop would end in them.
    for _ in 0..20 {
        let polled =
            std::future::poll_fn(|context| std::task::Poll::Ready(stopping.as_mut().poll(context)))
                .await;
        assert!(polled.is_pending(), "the stop ended while a write was held");
        tokio::task::yield_now().await;
    }
    drop(release);
    tokio::time::timeout(DEADLINE, stopping)
        .await
        .expect("the stop ended once the write did");

    let queued = tokio::time::timeout(DEADLINE, waiting)
        .await
        .expect("an answer");
    assert_eq!(queued.unwrap(), Err(Failure::Stopping));
    assert_eq!(on_disk(dir.path()).as_deref(), Some(&b"held"[..]));
    assert_eq!(
        value(secrets.book().load().entry(SECRET)),
        Some("held".into())
    );
    let late = tokio::time::timeout(DEADLINE, secrets.write(SECRET, Secret::new("late")))
        .await
        .expect("an answer");
    assert_eq!(late, Err(Failure::Stopping));
    assert_eq!(on_disk(dir.path()).as_deref(), Some(&b"held"[..]));
}

/// A panic of the work of a change answers unknown, not stopping, and unsettles the name. The task
/// takes the next change, which reads the disk first.
/// Break: answer `Stopping` where the work panicked.
#[tokio::test]
async fn a_panic_of_the_work_answers_unknown_and_unsettles_the_name() {
    let dir = tempfile::tempdir().unwrap();
    put(dir.path(), b"old", 0o600);
    let running = started(dir.path());
    *running.script.panic.lock().unwrap() = true;
    let panicked = running.secrets.write(SECRET, Secret::new("new")).await;
    assert_eq!(
        panicked,
        Err(Failure::Unknown(Failed {
            step: Step::Ended,
            cause: Cause::System(None),
        }))
    );
    let unsettled = entry(&running);
    assert!(matches!(
        unsettled.held,
        Held::Unreadable(SecretFault::Unsettled)
    ));
    assert_eq!(unsettled.generation, 1);

    *running.script.panic.lock().unwrap() = false;
    let next = running.secrets.write(SECRET, Secret::new("next")).await;
    assert_eq!(
        next,
        Ok(Done::Committed {
            reload: Reload::None
        })
    );
    assert_eq!(
        (entry(&running).generation, value(&entry(&running))),
        (3, Some("next".into()))
    );
    running.stopper.stop().await;
}

/// A handle over a channel that the test reads: each ask that comes is taken and dropped with its
/// reply, as where the task panics or is cancelled after it took the ask.
pub(super) fn dropping() -> (Secrets, tokio::task::JoinHandle<usize>) {
    let (asks, mut taken) = mpsc::channel(1);
    let secrets = Secrets {
        asks,
        book: SecretBook::unset(),
    };
    let reader = tokio::spawn(async move {
        let mut count = 0;
        while let Some(ask) = taken.recv().await {
            drop(ask);
            count += 1;
        }
        count
    });
    (secrets, reader)
}

fn new_key() -> tsig::NewKey {
    tsig::NewKey {
        name: dns_proto::Name::from_text("lost.example").unwrap(),
        algorithm: tadoru_core::TsigAlgorithm::HmacSha256,
        secret: tsig::KeySecret::Make,
    }
}

/// An ask that the task took and whose reply went with no answer is `Lost`, not `Stopping`, for
/// each of the four changes: the change may have taken. An ask that the channel refused, because
/// the task ended, is `Stopping`. Break: answer `Stopping` for both, as a bare `Option` does.
#[tokio::test]
async fn a_taken_ask_with_no_reply_is_lost_and_a_refused_one_is_stopping() {
    let (secrets, reader) = dropping();
    assert_eq!(
        secrets.write(SECRET, Secret::new("lost")).await,
        Err(Failure::Lost)
    );
    assert_eq!(secrets.clear(SECRET).await, Err(Failure::Lost));
    assert!(matches!(
        secrets.add_key(new_key()).await,
        Err(tsig::KeyFailure::Lost)
    ));
    assert!(matches!(
        secrets
            .remove_key(dns_proto::Name::from_text("lost.example").unwrap())
            .await,
        Err(tsig::KeyFailure::Lost)
    ));
    // The task ends, and the channel takes no more asks.
    reader.abort();
    assert!(reader.await.unwrap_err().is_cancelled());
    assert_eq!(
        secrets.write(SECRET, Secret::new("late")).await,
        Err(Failure::Stopping)
    );
    assert_eq!(secrets.clear(SECRET).await, Err(Failure::Stopping));
    assert!(matches!(
        secrets.add_key(new_key()).await,
        Err(tsig::KeyFailure::Stopping)
    ));
    assert!(matches!(
        secrets
            .remove_key(dns_proto::Name::from_text("lost.example").unwrap())
            .await,
        Err(tsig::KeyFailure::Stopping)
    ));
}

/// The check of a generation runs under the read lock, and a publish after it makes the same check
/// answer `None`.
/// Break: run `run` whatever the generation.
#[test]
fn a_reader_runs_only_while_its_generation_holds() {
    let book = SecretBook::new(Book {
        entries: NodeSecret::ALL.map(|_| Entry {
            generation: 0,
            held: Held::Unset,
        }),
        staging: Staging::None,
    });
    assert_eq!(
        book.while_current(SECRET, 0, |entry| entry.generation),
        Some(0)
    );
    let (generation, problems) = book.publish(SECRET, Held::Unreadable(SecretFault::Empty));
    assert_eq!(generation, 1);
    assert_eq!(problems.len(), 1);
    assert_eq!(book.while_current(SECRET, 0, |_| ()), None);
    assert_eq!(book.while_current(SECRET, 1, |_| ()), Some(()));
}

/// The log under `run`, at `info`, through the text or the JSON form of `tracing-subscriber`, which
/// print each field of each event and of its spans. A second subscriber is registered first and
/// never goes, so a line that a thread of another test met first is not read as never wanted.
fn logged_as(format: settings::LogFormat, run: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Kept(std::sync::Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    static BESIDE: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&BESIDE);
    let kept = Kept::default();
    let sink = kept.clone();
    let builder = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || sink.clone());
    let dispatch = match format {
        settings::LogFormat::Json => tracing::Dispatch::new(builder.json().finish()),
        settings::LogFormat::Text => tracing::Dispatch::new(builder.finish()),
    };
    tracing::dispatcher::with_default(&dispatch, run);
    let bytes = kept.0.lock().unwrap().clone();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// A value with a marker, through every way a change can fail or end, is in no answer and no log
/// line, and a file with a marker is in no line of the start.
/// Break: put the value in the text of an answer or a log line.
#[test]
fn no_answer_and_no_log_line_holds_a_value() {
    const MARKER: &str = "MARKER-e04d";
    for format in [settings::LogFormat::Text, settings::LogFormat::Json] {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), format!("{MARKER}\n").as_bytes(), 0o600);
        let mut answers = Vec::new();
        let said = logged_as(format, || {
            // The blocking threads of the file work log through the same capture, so a line
            // written there is seen too.
            let dispatch = tracing::dispatcher::get_default(Clone::clone);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .on_thread_start(move || {
                    std::mem::forget(tracing::dispatcher::set_default(&dispatch));
                })
                .build()
                .unwrap();
            runtime.block_on(async {
                let running = started(dir.path());
                let value = || Secret::new(format!("{MARKER}-value"));
                answers.push(
                    running
                        .secrets
                        .write(SECRET, Secret::new(format!("{MARKER}\n")))
                        .await,
                );
                *running.script.refuse.lock().unwrap() = Some(Refusal::DoesNotOpen);
                answers.push(running.secrets.write(SECRET, value()).await);
                *running.script.refuse.lock().unwrap() = None;
                for (step, when) in [
                    (Step::Write, When::Before),
                    (Step::SyncRoot, When::Before),
                    (Step::Rename, When::After),
                ] {
                    running.files.faults.clear();
                    running.files.faults.fail(step, when);
                    if step == Step::Rename {
                        running.files.faults.fail(Step::Look, When::Before);
                    }
                    answers.push(running.secrets.write(SECRET, value()).await);
                }
                running.files.faults.clear();
                answers.push(running.secrets.write(SECRET, value()).await);
                let book = format!("{:?}", running.secrets.book().load());
                assert!(!book.contains(MARKER), "{book}");
                running.stopper.stop().await;
            });
        });
        assert!(said.contains("is unreadable"), "{said}");
        assert!(said.contains("bad_character"), "{said}");
        assert!(said.contains("was not written"), "{said}");
        assert!(!said.contains(MARKER), "{format:?}: {said}");
        assert_eq!(answers.len(), 6);
        for answer in &answers {
            let shown = format!("{answer:?}");
            assert!(!shown.contains(MARKER), "{shown}");
            if let Err(Failure::Unwritten(failed) | Failure::Unknown(failed)) = answer {
                assert!(!failed.to_string().contains(MARKER));
            }
        }
    }
}
