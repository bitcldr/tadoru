use super::*;
use config::{Decided, Roots, Source, UpdatesWaiting};
use dns_proto::Update;
use settings::Live;
use tadoru_core::UnixSeconds;
use tokio::sync::oneshot;

const APEX: &[u8] = b"\x04home\x04arpa\x00";

/// The prunes of a tick whose task panicked give the line that names the task by its id, and
/// no part of the message of the panic, which holds a sentinel.
/// The panic is real, from a task of tokio. Break: the `JoinError` in the line.
#[tokio::test]
async fn a_tick_whose_prunes_panicked_names_its_task_alone() {
    #[allow(clippy::panic)]
    let joined = tokio::spawn(async { panic!("hunter2 in the prunes") }).await;
    let error = joined
        .map(|()| unreachable!("the task panics"))
        .unwrap_err();
    let id = error.id().to_string();
    let line = pruned_tick(Err(error), &mut crate::record_prune::Warnings::default())
        .expect("a line for the panic");
    assert_eq!(
        line,
        format!(
            "the prunes of a tick stopped, and the next tick tries again: the task {id} \
             panicked; its message is on standard error"
        )
    );
    assert!(!line.contains("hunter2"), "{line}");
}

/// A manager over a tempdir that serves `home.arpa`, whose policy lets 192.0.2.1 change the A
/// records below it, with its live pointer, as a started server holds them. `hook` is the
/// zones hook, where a test needs one.
fn served(
    hook: Option<Box<dyn settings::live::ZonesCommitted>>,
) -> (tempfile::TempDir, Arc<ConfigManager>, Arc<Live>) {
    served_with(hook, None)
}

/// [`served`], with a preflight for each generation, where a test needs one.
fn served_with(
    hook: Option<Box<dyn settings::live::ZonesCommitted>>,
    preflight: Option<Box<dyn config::command::Preflight>>,
) -> (tempfile::TempDir, Arc<ConfigManager>, Arc<Live>) {
    served_queued(hook, preflight, None)
}

/// [`served_with`], with the queue of the query path that a freeze waits for, as the binary
/// hands it in.
fn served_queued(
    hook: Option<Box<dyn settings::live::ZonesCommitted>>,
    preflight: Option<Box<dyn config::command::Preflight>>,
    queue: Option<UpdateQueue>,
) -> (tempfile::TempDir, Arc<ConfigManager>, Arc<Live>) {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::state_file::testing::state_file(&roots.state.path).unwrap();
    let live = Arc::new(Live::starting());
    let mut manager = ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    if let Some(hook) = hook {
        manager = manager.with_zones_commit(hook);
    }
    if let Some(preflight) = preflight {
        manager = manager.with_preflight(preflight);
    }
    if let Some(queue) = queue {
        manager = manager.with_updates_waiting(Box::new(waiting_on(
            queue,
            std::time::Duration::from_millis(500),
        )));
    }
    manager.adopt(UnixSeconds::new(100)).unwrap();
    let files = |file: &str, content: &str| config::Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/home-arpa/{file}")),
        content: content.into(),
    };
    let zone_toml = "name = \"home.arpa\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n[[update.allow]]\n\
                     from = [\"192.0.2.1\"]\nnames = [\"*.home.arpa\"]\ntypes = [\"A\"]\n";
    let records = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                   ns IN A 192.168.1.1\n";
    let add_zone = config::Command {
        id: config::CommandId::new("add-zone").unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::Batch(vec![
            files("zone.toml", zone_toml),
            files("records.zone", records),
        ]),
    };
    manager.submit(add_zone, UnixSeconds::new(150)).unwrap();
    (dir, Arc::new(manager), live)
}

/// An update of `home.arpa` with these prerequisites and update records, each an owner label
/// and the rest of the record from the type on.
fn update(prerequisites: &[(&str, &[u8])], updates: &[(&str, &[u8])]) -> Update<'static> {
    let count = |records: &[(&str, &[u8])]| u16::try_from(records.len()).unwrap().to_be_bytes();
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1];
    bytes.extend_from_slice(&count(prerequisites));
    bytes.extend_from_slice(&count(updates));
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(APEX);
    bytes.extend_from_slice(&[0, 6, 0, 1]);
    for (label, rest) in prerequisites.iter().chain(updates) {
        bytes.push(u8::try_from(label.len()).unwrap());
        bytes.extend_from_slice(label.as_bytes());
        bytes.extend_from_slice(APEX);
        bytes.extend_from_slice(rest);
    }
    Update::parse(&bytes).unwrap().into_owned()
}

/// The A record 192.0.2.`last`, from its type on.
fn address(last: u8) -> [u8; 14] {
    [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]
}

/// The prerequisite "the name is in use" (RFC 2136 section 2.4.4).
const IN_USE: &[u8] = &[0, 255, 0, 255, 0, 0, 0, 0, 0, 0];

/// A request from 192.0.2.1 over TCP that its query waits for, with the receiver of its code.
fn request(update: Update<'static>) -> (UpdateRequest, oneshot::Receiver<UpdateAnswer>) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    UpdateRequest::new(
        zone::ZoneId::new("home-arpa").unwrap(),
        update,
        zone::Sender::new("192.0.2.1".parse().unwrap(), zone::Transport::Stream),
        pipeline::Transport::Tcp,
        deadline,
    )
}

/// Send each request, start the answering end, and give each answer, `None` where nothing
/// answered. The requests are all in the channel before the answering end reads the first.
async fn answered(
    manager: &Arc<ConfigManager>,
    requests: Vec<(UpdateRequest, oneshot::Receiver<UpdateAnswer>)>,
) -> Vec<Option<UpdateAnswer>> {
    let (channel, receiver) = mpsc::unbounded_channel();
    let mut answers = Vec::new();
    for (request, answer) in requests {
        channel.send(request).unwrap();
        answers.push(answer);
    }
    drop(channel);
    tokio::spawn(answer(Arc::clone(manager), receiver))
        .await
        .unwrap();
    let mut codes = Vec::new();
    for answer in answers {
        codes.push(answer.await.ok());
    }
    codes
}

/// The answer of the applier with this code and this result.
fn replied(rcode: Rcode, result: UpdateResult) -> UpdateAnswer {
    UpdateAnswer {
        rcode,
        result,
        extended: None,
    }
}

/// Whether the live snapshot serves a record at `label.home.arpa`.
fn holds(live: &Live, label: &str) -> bool {
    let name = dns_proto::Name::from_text(&format!("{label}.home.arpa")).unwrap();
    live.load()
        .zones
        .iter()
        .any(|zone| zone.holds().any(|record| record.name == name))
}

/// The transactions in the journal of `home.arpa`.
fn transactions(dir: &tempfile::TempDir) -> usize {
    let path = dir.path().join("state/zones/home-arpa/updates.jnl");
    let bytes = std::fs::read(path).unwrap();
    zone::journal::read(&bytes).unwrap().transactions.len()
}

/// The rows of updates in the ledger.
#[cfg(debug_assertions)]
fn update_rows(dir: &tempfile::TempDir) -> i64 {
    let control = state::state_file::testing::control(&dir.path().join("state")).unwrap();
    let connection = control.lock_for_tests();
    connection
        .query_row(
            "SELECT count(*) FROM commands WHERE origin = 'dynamic-update'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// An update applies, is answered NOERROR, and the live snapshot holds it.
#[tokio::test]
async fn an_update_applies_and_answers_noerror() {
    let (dir, manager, live) = served(None);
    let add = update(&[], &[("a", &address(1))]);
    let codes = answered(&manager, vec![request(add)]).await;
    assert_eq!(
        codes,
        [Some(replied(Rcode::NOERROR, UpdateResult::Applied))]
    );
    assert!(holds(&live, "a"));
    assert_eq!(transactions(&dir), 1);
}

/// An update that the query path let in waits in the queue, and its zone is frozen before the
/// command applier takes it: the applier refuses it with REFUSED, counted as refused, and the
/// answer carries the code 18 of a frozen zone, which the query path writes over a connection.
/// Nothing is written to the journal of the zone after the freeze.
#[tokio::test]
async fn an_update_that_waits_while_its_zone_freezes_gets_code_18() {
    let (dir, manager, live) = served(None);
    let waiting = request(update(&[], &[("a", &address(1))]));
    let id = zone::ZoneId::new("home-arpa").unwrap();
    manager
        .zones()
        .freeze(
            &id,
            config::CommandId::new("freeze").unwrap(),
            (
                config::ChangeOrigin::Filesystem,
                tadoru_core::rights::Authority::Server,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(200),
        )
        .unwrap();
    let before = transactions(&dir);
    let codes = answered(&manager, vec![waiting]).await;
    assert_eq!(
        codes,
        [Some(UpdateAnswer {
            rcode: Rcode::REFUSED,
            result: UpdateResult::Refused,
            extended: Some(UpdateExtended::Frozen),
        })]
    );
    assert!(!holds(&live, "a"));
    assert_eq!(transactions(&dir), before);
}

/// The freeze waits for the queue until the latest deadline of an update in it, as its query
/// took it, and the allowance of the applier: a reload that shortens the deadline after the
/// update came does not cut the wait. With no update in the queue, the allowance alone. Review
/// found the wait read from the live configuration.
#[tokio::test]
async fn a_freeze_waits_by_the_deadline_of_the_updates_in_the_queue() {
    let queue = UpdateQueue::default();
    let hook = waiting_on(queue.clone(), std::time::Duration::from_millis(500));
    let zone = zone::ZoneId::new("home-arpa").unwrap();
    assert_eq!(hook.longest(&zone), std::time::Duration::from_millis(500));
    let held = queue
        .request(
            zone.clone(),
            update(&[], &[("a", &address(1))]),
            zone::Sender::new("192.0.2.1".parse().unwrap(), zone::Transport::Stream),
            pipeline::Transport::Tcp,
            tokio::time::Instant::now() + std::time::Duration::from_secs(20),
        )
        .expect("a place in the queue");
    let longest = hook.longest(&zone);
    assert!(
        longest > std::time::Duration::from_secs(20)
            && longest <= std::time::Duration::from_millis(20_500),
        "{longest:?}"
    );
    assert_eq!(hook.waiting(&zone), 1);
    drop(held);
    assert_eq!(hook.waiting(&zone), 0);
}

/// With the queue of the query path as the binary hands it in, a freeze waits for an update
/// that holds a place, outside the lock of the applier, so the update applies before the
/// freeze: it answers NOERROR, and its transaction is in the journal before the freeze. Review
/// found no test that the wait runs outside the lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_freeze_waits_for_an_update_in_the_queue_and_it_applies_first() {
    let queue = UpdateQueue::default();
    let (dir, manager, _live) = served_queued(None, None, Some(queue.clone()));
    let (waiting, answered) = queue
        .request(
            zone::ZoneId::new("home-arpa").unwrap(),
            update(&[], &[("a", &address(1))]),
            zone::Sender::new("192.0.2.1".parse().unwrap(), zone::Transport::Stream),
            pipeline::Transport::Tcp,
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        )
        .expect("a place in the queue");
    let freezing = tokio::task::spawn_blocking({
        let manager = Arc::clone(&manager);
        move || {
            manager.zones().freeze(
                &zone::ZoneId::new("home-arpa").unwrap(),
                config::CommandId::new("freeze").unwrap(),
                (
                    config::ChangeOrigin::Filesystem,
                    tadoru_core::rights::Authority::Server,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(300),
            )
        }
    });
    // The queue is closed while the freeze waits: a later update of the zone takes no place, and
    // the query path refuses it as frozen, while the one before goes on.
    let later = || {
        queue.request(
            zone::ZoneId::new("home-arpa").unwrap(),
            update(&[], &[("b", &address(2))]),
            zone::Sender::new("192.0.2.1".parse().unwrap(), zone::Transport::Stream),
            pipeline::Transport::Tcp,
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        )
    };
    super::answers::until("the closed queue takes no update", || later().is_none()).await;
    // The freeze waits on the queue now, and holds no lock: the applier takes the update.
    assert!(!freezing.is_finished(), "the freeze waits for the queue");
    assert_eq!(queue.waiting(&zone::ZoneId::new("home-arpa").unwrap()), 1);
    let (channel, receiver) = mpsc::unbounded_channel();
    channel.send(waiting).unwrap();
    drop(channel);
    tokio::spawn(answer(Arc::clone(&manager), receiver))
        .await
        .unwrap();
    assert_eq!(
        answered.await.ok(),
        Some(replied(Rcode::NOERROR, UpdateResult::Applied))
    );
    let frozen = freezing.await.unwrap().unwrap();
    assert!(matches!(frozen, config::Freeze::Made(_)), "{frozen:?}");
    // The freeze opened the queue again: the zone itself is frozen now, which the query path
    // reads before the queue.
    assert!(later().is_some(), "the queue is open after the freeze");
    let path = dir.path().join("state/zones/home-arpa/updates.jnl");
    let bytes = std::fs::read(path).unwrap();
    let kinds: Vec<zone::journal::Kind> = zone::journal::read(&bytes)
        .unwrap()
        .transactions
        .iter()
        .map(|(transaction, _)| transaction.kind)
        .collect();
    let change = kinds
        .iter()
        .position(|kind| *kind == zone::journal::Kind::Change)
        .expect("the change");
    let freeze = kinds
        .iter()
        .position(|kind| *kind == zone::journal::Kind::Freeze)
        .expect("the freeze");
    assert!(change < freeze, "{kinds:?}");
}

/// Two identical requests are two commands: the first applies and the second changes nothing.
/// Both answer NOERROR, the journal holds one transaction, and the ledger two rows.
#[cfg(debug_assertions)]
#[tokio::test]
async fn two_identical_requests_answer_applied_then_unchanged() {
    let (dir, manager, _live) = served(None);
    let add = update(&[], &[("a", &address(1))]);
    let codes = answered(&manager, vec![request(add.clone()), request(add)]).await;
    assert_eq!(
        codes,
        [
            Some(replied(Rcode::NOERROR, UpdateResult::Applied)),
            Some(replied(Rcode::NOERROR, UpdateResult::Unchanged)),
        ]
    );
    assert_eq!(transactions(&dir), 1);
    assert_eq!(update_rows(&dir), 2);
}

/// A prerequisite that fails answers its own code: a name not in use is NXDOMAIN (RFC 2136
/// section 3.2.5), and nothing is written to the journal.
#[tokio::test]
async fn a_failed_prerequisite_answers_its_code() {
    let (dir, manager, live) = served(None);
    let conditional = update(&[("b", IN_USE)], &[("a", &address(1))]);
    let codes = answered(&manager, vec![request(conditional)]).await;
    assert_eq!(
        codes,
        [Some(replied(Rcode::NXDOMAIN, UpdateResult::Refused))]
    );
    assert!(!holds(&live, "a"));
    assert!(
        !dir.path()
            .join("state/zones/home-arpa/updates.jnl")
            .exists()
    );
}

/// A request that nobody waits for writes no row: one whose query is gone, and one whose
/// deadline passed. The control: a request that its query waits for writes one.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_abandoned_update_writes_no_row() {
    let (dir, manager, live) = served(None);
    let (gone, gone_answer) = request(update(&[], &[("a", &address(1))]));
    drop(gone_answer);
    let (mut late, _late_answer) = request(update(&[], &[("b", &address(2))]));
    late.deadline = tokio::time::Instant::now();
    let waited = request(update(&[], &[("c", &address(3))]));
    let (channel, receiver) = mpsc::unbounded_channel();
    channel.send(gone).unwrap();
    channel.send(late).unwrap();
    channel.send(waited.0).unwrap();
    drop(channel);
    tokio::spawn(answer(Arc::clone(&manager), receiver))
        .await
        .unwrap();
    assert_eq!(waited.1.await.unwrap().rcode, Rcode::NOERROR);
    assert_eq!(update_rows(&dir), 1);
    assert!(!holds(&live, "a") && !holds(&live, "b") && holds(&live, "c"));
}

/// The check that the applier asks under its lock reads the reply and the deadline of the
/// request: an open reply before its deadline is wanted, and a closed reply or a deadline that
/// passed is not.
#[tokio::test]
async fn the_check_of_a_request_reads_its_reply_and_its_deadline() {
    let later = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    let (open, _kept) = request(update(&[], &[("a", &address(1))]));
    assert!(wanted(&open.reply, later)());
    let (closed, gone) = request(update(&[], &[("a", &address(1))]));
    drop(gone);
    assert!(!wanted(&closed.reply, later)());
    let (late, _kept) = request(update(&[], &[("a", &address(1))]));
    assert!(!wanted(&late.reply, tokio::time::Instant::now())());
}

/// The second look at a request, on the blocking thread, drops one that nobody waits for any
/// more: its query is gone, or its deadline is now. Neither writes a row.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_second_look_drops_a_request_that_nobody_waits_for() {
    let (dir, manager, _live) = served(None);
    let (gone, answer) = request(update(&[], &[("a", &address(1))]));
    drop(answer);
    assert_eq!(apply(&manager, gone, crate::unix_time()), None);
    let (mut late, _answer) = request(update(&[], &[("b", &address(2))]));
    late.deadline = tokio::time::Instant::now();
    assert_eq!(apply(&manager, late, crate::unix_time()), None);
    assert_eq!(update_rows(&dir), 0);
}

/// The updates of a zone apply in the order the query path sent them. Each one after the
/// first needs the name that the one before it adds, so a request taken out of turn fails its
/// prerequisite with NXDOMAIN.
#[tokio::test]
async fn the_updates_of_a_zone_apply_in_order() {
    let (_dir, manager, live) = served(None);
    let requests = vec![
        request(update(&[], &[("o1", &address(1))])),
        request(update(&[("o1", IN_USE)], &[("o2", &address(2))])),
        request(update(&[("o2", IN_USE)], &[("o3", &address(3))])),
    ];
    let codes = answered(&manager, requests).await;
    assert_eq!(
        codes,
        [Some(replied(Rcode::NOERROR, UpdateResult::Applied)); 3]
    );
    assert!(holds(&live, "o3"));
}

/// A zone whose publish did not settle answers SERVFAIL. The zones hook panics once, so the
/// first update stops its blocking thread and gets no answer, which the query path answers
/// SERVFAIL. The answering end goes on, and the next update finds the zone unsettled.
#[tokio::test]
async fn an_unsettled_zone_answers_servfail() {
    let panicked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hook: Box<dyn settings::live::ZonesCommitted> = {
        let panicked = Arc::clone(&panicked);
        Box::new(move |_: &Arc<zone::Zones>| {
            if !panicked.swap(true, std::sync::atomic::Ordering::SeqCst) {
                panic!("a zones hook that fails once");
            }
        })
    };
    let (_dir, manager, _live) = served(Some(hook));
    let requests = vec![
        request(update(&[], &[("a", &address(1))])),
        request(update(&[], &[("b", &address(2))])),
    ];
    let codes = answered(&manager, requests).await;
    assert_eq!(
        codes,
        [None, Some(replied(Rcode::SERVFAIL, UpdateResult::Failed))]
    );
}

/// An update while a change of signed zones is not at its end gets SERVFAIL and counts as
/// failed. Its line is at debug, so a client that sends it again and again fills no log.
/// Break: the line of a failed update.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_update_that_waits_for_a_change_of_signed_zones_logs_at_debug() {
    let (_dir, manager, live) = served(None);
    let open = config::CommandId::new("signs").unwrap();
    config::open_change_for_tests(&manager, &open, true);
    for (level, lines) in [(tracing::Level::INFO, 0), (tracing::Level::DEBUG, 1)] {
        let kept = crate::aname::testing::Kept::default();
        let _log = tracing::subscriber::set_default(kept.subscriber(level));
        let (sent, _answer) = request(update(&[], &[("w", &address(1))]));
        assert_eq!(
            apply(&manager, sent, crate::unix_time()),
            Some(replied(Rcode::SERVFAIL, UpdateResult::Failed))
        );
        let text = kept.text();
        assert_eq!(
            text.matches("an update came while").count(),
            lines,
            "{text}"
        );
        assert!(!text.contains("an update failed"), "{text}");
    }
    assert!(!holds(&live, "w"));
}

/// The timer of the checkpoints gives way to the updates in the queue of the query path, a
/// queued one, one being applied and an abandoned one included, and runs the due checkpoint
/// once the queue is empty. Its preflight blocks until the test has every answer, so a timer
/// that ran first would leave the updates waiting for the lock past the time of the test.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_timer_gives_way_to_the_queue_of_the_query_path() {
    let home = || zone::ZoneId::new("home-arpa").unwrap();
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    let waiting = Arc::clone(&armed);
    let preflight: Box<dyn config::command::Preflight> = Box::new(move |_: &settings::Snapshot| {
        if waiting.swap(false, std::sync::atomic::Ordering::SeqCst) {
            let _ = released.lock().unwrap().recv();
        }
        Ok(())
    });
    let (_dir, manager, live) = served_with(None, Some(preflight));
    let add = update(&[], &[("a", &address(1))]);
    assert_eq!(answered(&manager, vec![request(add)]).await.len(), 1);
    config::set_checkpoint_limits_for_tests(&manager, 0, u64::MAX);
    config::note_due_for_tests(&manager, &home());
    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let before = live.revision();

    let queue = UpdateQueue::default();
    let queued = |label: &str, last: u8, wait: std::time::Duration| {
        queue
            .request(
                home(),
                update(&[], &[(label, &address(last))]),
                zone::Sender::new("192.0.2.1".parse().unwrap(), zone::Transport::Stream),
                pipeline::Transport::Tcp,
                tokio::time::Instant::now() + wait,
            )
            .unwrap()
    };
    let (first, first_answer) = queued("b", 2, std::time::Duration::from_secs(30));
    let (second, second_answer) = queued("c", 3, std::time::Duration::from_secs(30));
    let (abandoned, _) = queued("d", 4, std::time::Duration::ZERO);
    let (channel, receiver) = mpsc::unbounded_channel();
    for request in [first, second, abandoned] {
        channel.send(request).unwrap();
    }
    // The timer starts with the updates in the queue, and before the loop that answers them.
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let tick = std::time::Duration::from_millis(10);
    let busy = {
        let queue = queue.clone();
        move || !queue.is_empty()
    };
    let timer = tokio::spawn(checkpoints_every(
        Arc::clone(&manager),
        busy,
        stopping,
        (tick, crate::record_prune::Warnings::default()),
    ));
    tokio::time::sleep(tick * 5).await;
    let answering = tokio::spawn(answer(Arc::clone(&manager), receiver));
    let within = |answer| tokio::time::timeout(std::time::Duration::from_secs(10), answer);
    let rcode = |answer: Result<Result<UpdateAnswer, _>, _>| answer.unwrap().unwrap().rcode;
    assert_eq!(rcode(within(first_answer).await), Rcode::NOERROR);
    assert_eq!(rcode(within(second_answer).await), Rcode::NOERROR);
    assert_eq!(live.revision(), before, "no checkpoint while updates wait");
    release.send(()).unwrap();
    let started = std::time::Instant::now();
    while live.revision() == before && started.elapsed() < std::time::Duration::from_secs(10) {
        tokio::time::sleep(tick).await;
    }
    assert!(queue.is_empty(), "every place is given back");
    assert_eq!(
        live.revision(),
        before.value() + 1,
        "the checkpoint once the queue is empty"
    );
    stop.send(true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), timer)
        .await
        .expect("the timer stops when it is told")
        .unwrap();
    drop(channel);
    answering.await.unwrap();
}

/// A start over `dir` that holds the serial witness, in the order of the binary up to its
/// publish: the witness, the recovery, and the replay, published into the live snapshot that
/// it gives. It runs no move of the serial witness, so a zone that must move waits for one.
fn started_with_witness(dir: &tempfile::TempDir, now: i64) -> (Arc<ConfigManager>, Arc<Live>) {
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    manager
        .witness()
        .open_witness(UnixSeconds::new(now))
        .unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
    let running = manager.verified_current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    (Arc::new(manager), live)
}

/// The serial that `home.arpa` serves, and whether it is stopped.
fn home(live: &Live) -> (u32, bool) {
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "home-arpa")
        .unwrap();
    (zone.soa().serial.value(), zone.stopped().is_some())
}

/// Each tick of the checkpoints runs the moves of the serial witness that wait. `home.arpa`
/// serves 1 and gets its row at a first start. Its row then moves to 6, as after a crash
/// between the row of a writer and its append, so the next start publishes the zone stopped,
/// waiting for its move. The control: nothing moves it for a while with no tick. Then the timer
/// of the checkpoints moves it to 7, and it serves.
#[tokio::test]
async fn a_tick_runs_the_moves_that_wait() {
    let (dir, manager, live) = served(None);
    drop((manager, live));
    let (manager, live) = started_with_witness(&dir, 200);
    assert_eq!(home(&live), (1, false));
    drop((manager, live));
    let store = state::testing::witness(&dir.path().join("state")).unwrap();
    let mut ahead = store
        .read_all()
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.zone_id.as_deref() == Some("home-arpa"))
        .unwrap();
    ahead.serial = dns_proto::Serial::new(6);
    store.record(&[state::WitnessWrite::Import(ahead)]).unwrap();
    drop(store);
    let (manager, live) = started_with_witness(&dir, 300);
    assert_eq!(home(&live), (1, true), "the zone waits for its move");
    let tick = std::time::Duration::from_millis(10);
    tokio::time::sleep(tick * 5).await;
    assert_eq!(home(&live), (1, true), "nothing moves it with no tick");
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let timer = tokio::spawn(checkpoints_every(
        Arc::clone(&manager),
        || false,
        stopping,
        (tick, crate::record_prune::Warnings::default()),
    ));
    let started = std::time::Instant::now();
    while home(&live) != (7, false) && started.elapsed() < std::time::Duration::from_secs(10) {
        tokio::time::sleep(tick).await;
    }
    assert_eq!(home(&live), (7, false), "the tick moved the zone");
    stop.send(true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), timer)
        .await
        .expect("the timer stops when it is told")
        .unwrap();
}

/// A panic of the rounds of a tick gives its own log line, and the next tick goes on.
#[tokio::test]
async fn a_panic_of_the_rounds_is_logged_and_the_next_tick_goes_on() {
    let pruned = tokio::task::spawn_blocking(|| -> config::command::Rounds {
        panic!("the rounds of a test")
    })
    .await;
    let mut warnings = crate::record_prune::Warnings::default();
    let line = pruned_tick(pruned, &mut warnings).unwrap();
    assert!(
        line.starts_with("the prunes of a tick stopped, and the next tick tries again: "),
        "{line}"
    );
    let done = config::command::Rounds {
        events: Vec::new(),
        end: config::command::RoundsEnd::Done,
    };
    assert_eq!(pruned_tick(Ok(done), &mut warnings), None);
}

/// A manager whose zone `home.arpa` took one update and is due for a checkpoint, with the
/// revision before it. Its zones hook blocks the next update while `held` is set, until
/// `release` gets a message, and says on `entered` that it blocks.
#[cfg(debug_assertions)]
async fn due_zone() -> (
    tempfile::TempDir,
    Arc<ConfigManager>,
    Arc<Live>,
    u64,
    Arc<std::sync::atomic::AtomicBool>,
    std::sync::mpsc::Sender<()>,
    std::sync::mpsc::Receiver<()>,
) {
    let held = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (enter, entered) = std::sync::mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    let holding = Arc::clone(&held);
    let hook: Box<dyn settings::live::ZonesCommitted> = Box::new(move |_: &Arc<zone::Zones>| {
        if holding.swap(false, std::sync::atomic::Ordering::SeqCst) {
            let _ = enter.send(());
            let _ = released.lock().unwrap().recv();
        }
    });
    let (dir, manager, live) = served(Some(hook));
    let add = update(&[], &[("a", &address(1))]);
    assert_eq!(answered(&manager, vec![request(add)]).await.len(), 1);
    config::set_checkpoint_limits_for_tests(&manager, 0, u64::MAX);
    config::note_due_for_tests(&manager, &zone::ZoneId::new("home-arpa").unwrap());
    let before = live.revision();
    (dir, manager, live, before.value(), held, release, entered)
}

/// The timer of `manager` with a short tick, and what its ticks saw of `queue`.
#[cfg(debug_assertions)]
fn timer_of(
    manager: &Arc<ConfigManager>,
    queue: &UpdateQueue,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::watch::Sender<bool>,
    Arc<std::sync::Mutex<Vec<bool>>>,
) {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let saw = Arc::clone(&seen);
    let queue = queue.clone();
    let busy = move || {
        let busy = !queue.is_empty();
        saw.lock().unwrap().push(busy);
        busy
    };
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let timer = tokio::spawn(checkpoints_every(
        Arc::clone(manager),
        busy,
        stopping,
        (
            std::time::Duration::from_millis(10),
            crate::record_prune::Warnings::default(),
        ),
    ));
    (timer, stop, seen)
}

/// Wait until `live` is past `before`, or ten seconds.
#[cfg(debug_assertions)]
async fn past(live: &Live, before: u64) {
    let started = std::time::Instant::now();
    while live.revision() == before && started.elapsed() < std::time::Duration::from_secs(10) {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// A request of `home.arpa` in `queue`, with `wait` before its deadline.
#[cfg(debug_assertions)]
fn queued(
    queue: &UpdateQueue,
    wait: std::time::Duration,
) -> (UpdateRequest, oneshot::Receiver<UpdateAnswer>) {
    queue
        .request(
            zone::ZoneId::new("home-arpa").unwrap(),
            update(&[], &[("b", &address(2))]),
            zone::Sender::new("192.0.2.1".parse().unwrap(), zone::Transport::Stream),
            pipeline::Transport::Tcp,
            tokio::time::Instant::now() + wait,
        )
        .unwrap()
}

/// An update that the loop took out of the channel holds its place while it is applied: the
/// tick in that time sees the queue busy, and no checkpoint runs. A later tick waits for the
/// lock that the update holds, so the test sees one. The checkpoint runs once the update is
/// answered.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_update_being_applied_holds_the_timer_back() {
    let (_dir, manager, live, before, held, release, entered) = due_zone().await;
    let queue = UpdateQueue::default();
    held.store(true, std::sync::atomic::Ordering::SeqCst);
    let (request, answer_of) = queued(&queue, std::time::Duration::from_secs(30));
    let (channel, receiver) = mpsc::unbounded_channel();
    channel.send(request).unwrap();
    let answering = tokio::spawn(answer(Arc::clone(&manager), receiver));
    tokio::task::spawn_blocking(move || entered.recv().unwrap())
        .await
        .unwrap();
    let (timer, stop, seen) = timer_of(&manager, &queue);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let ticks = seen.lock().unwrap().clone();
    assert!(
        !ticks.is_empty() && ticks.iter().all(|busy| *busy),
        "{ticks:?}"
    );
    assert_eq!(
        live.revision(),
        before,
        "no checkpoint while the update is applied"
    );
    release.send(()).unwrap();
    assert_eq!(answer_of.await.unwrap().rcode, Rcode::NOERROR);
    past(&live, before).await;
    assert_eq!(live.revision(), before + 1);
    stop.send(true).unwrap();
    timer.await.unwrap();
    drop(channel);
    answering.await.unwrap();
}

/// An abandoned request holds its place while it waits in the channel: each tick before the
/// loop starts sees the queue busy, and no checkpoint runs. The loop drops it, which gives the
/// place back, and the checkpoint runs.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_abandoned_request_holds_its_place_until_it_is_dropped() {
    let (_dir, manager, live, before, _held, _release, _entered) = due_zone().await;
    let queue = UpdateQueue::default();
    let (abandoned, _) = queued(&queue, std::time::Duration::ZERO);
    // The count of the zone that a freeze waits for, and none for another zone.
    let home = zone::ZoneId::new("home-arpa").unwrap();
    assert_eq!(queue.waiting(&home), 1);
    assert_eq!(queue.waiting(&zone::ZoneId::new("other").unwrap()), 0);
    let (channel, receiver) = mpsc::unbounded_channel();
    channel.send(abandoned).unwrap();
    let (timer, stop, seen) = timer_of(&manager, &queue);
    super::answers::until("two ticks", || seen.lock().unwrap().len() > 1).await;
    let ticks = seen.lock().unwrap().clone();
    assert!(ticks.iter().all(|busy| *busy), "{ticks:?}");
    assert_eq!(live.revision(), before, "no checkpoint while it waits");
    let answering = tokio::spawn(answer(Arc::clone(&manager), receiver));
    past(&live, before).await;
    assert!(queue.is_empty());
    assert_eq!(queue.waiting(&home), 0);
    assert_eq!(live.revision(), before + 1);
    stop.send(true).unwrap();
    timer.await.unwrap();
    drop(channel);
    answering.await.unwrap();
}
/// `zone.toml` of `home.arpa` with `rules`, as a revision at `at`.
fn rules(manager: &ConfigManager, name: &str, rules: &str, at: i64) {
    let command = config::Command {
        id: config::CommandId::new(name).unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/home-arpa/zone.toml"),
            content: format!(
                "name = \"home.arpa\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \
                 \"::/0\"]\n{rules}"
            ),
        },
    };
    manager.submit(command, UnixSeconds::new(at)).unwrap();
}

/// A rule of the key `up.home.arpa` alone for the A records below the apex, with the default
/// of `udp`.
const OF_KEY: &str = "[[update.allow]]\nkey = [\"up.home.arpa\"]\nnames = [\"*.home.arpa\"]\n\
                      types = [\"A\"]\n";

/// A request of `home.arpa` that adds `b`, from `sender` over `transport`.
fn sent(
    sender: zone::Sender,
    transport: pipeline::Transport,
) -> (UpdateRequest, oneshot::Receiver<UpdateAnswer>) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    UpdateRequest::new(
        zone::ZoneId::new("home-arpa").unwrap(),
        update(&[], &[("b", &address(2))]),
        sender,
        transport,
        deadline,
    )
}

/// The sender at `address`, `way`, signed by `up.home.arpa`.
fn of_the_key(address: [u8; 4], way: zone::Transport) -> zone::Sender {
    zone::Sender::new(address.into(), way)
        .with_key(dns_proto::Name::from_text("up.home.arpa.").unwrap())
}

/// A request signed by the key goes through `apply` to the real applier and applies under the
/// rule of the key alone, over a stream and as a relayed datagram. Break: `apply` builds the
/// sender again with no key.
#[tokio::test]
async fn a_request_of_a_key_applies_through_the_applier() {
    let (_dir, manager, live) = served(None);
    rules(&manager, "of-key", OF_KEY, 160);
    let stream = sent(
        of_the_key([192, 0, 2, 1], zone::Transport::Stream),
        pipeline::Transport::Tcp,
    );
    let relayed = sent(
        of_the_key([192, 0, 2, 9], zone::Transport::Relayed),
        pipeline::Transport::Udp,
    );
    for (answer, case) in answered(&manager, vec![stream])
        .await
        .into_iter()
        .zip(["stream"])
    {
        assert_eq!(
            answer,
            Some(replied(Rcode::NOERROR, UpdateResult::Applied)),
            "{case}"
        );
    }
    assert!(holds(&live, "b"));
    let answers = answered(&manager, vec![relayed]).await;
    assert_eq!(
        answers,
        [Some(replied(Rcode::NOERROR, UpdateResult::Unchanged))]
    );
}

/// A relayed request of the key waits while a revision puts in the place of the rule of the key
/// a rule by address that holds the client that the header claims and takes UDP. Through
/// `apply` and the real applier, it is REFUSED, the zone holds no new record, and the journal no
/// new transaction. Break: `apply` builds the sender again as one over UDP, so the way is lost
/// at this boundary and the rule by address takes it.
#[tokio::test]
async fn a_relayed_request_meets_no_rule_by_address_through_the_applier() {
    let (dir, manager, live) = served(None);
    rules(&manager, "of-key", OF_KEY, 160);
    let journal = dir.path().join("state/zones/home-arpa/updates.jnl");
    let count = || match journal.exists() {
        true => transactions(&dir),
        false => 0,
    };
    let before = count();
    let request = sent(
        of_the_key([192, 0, 2, 9], zone::Transport::Relayed),
        pipeline::Transport::Udp,
    );
    rules(
        &manager,
        "by-address",
        "[[update.allow]]\nfrom = [\"192.0.2.9\"]\nnames = [\"*.home.arpa\"]\ntypes = [\"A\"]\n\
         udp = true\n",
        170,
    );
    let answers = answered(&manager, vec![request]).await;
    let rcode = answers[0].as_ref().map(|answer| answer.rcode);
    assert_eq!(rcode, Some(Rcode::REFUSED));
    assert!(!holds(&live, "b"));
    assert_eq!(count(), before);
}

/// The applier reads the doubt of a zone from the queue that the query path reads too. So an update
/// that it turns away in a doubt gets no answer, and SERVFAIL with no doubt.
/// Break: the applier does not ask the queue.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_update_that_is_turned_away_in_a_doubt_gets_no_answer() {
    let queue = UpdateQueue::default();
    let (_dir, manager, _live) = served_queued(None, None, Some(queue.clone()));
    manager.close();
    let zone = zone::ZoneId::new("home-arpa").unwrap();
    for is_in_doubt in [true, false] {
        let doubt = is_in_doubt.then(|| queue.doubt(&zone, DoubtOwner::Start));
        let sent = queued(&queue, std::time::Duration::from_secs(30));
        let said = answered(&manager, vec![sent]).await;
        let right = match is_in_doubt {
            true => UpdateAnswer::not_known(),
            false => replied(Rcode::SERVFAIL, UpdateResult::Failed),
        };
        assert_eq!(said, [Some(right)], "{is_in_doubt}");
        drop(doubt);
    }
}

/// The number of a request that the applier of a test takes as a panic.
const PANICS: u8 = 99;

/// The answering end with an applier that holds each request until the test lets its zone go.
struct Applier {
    channel: mpsc::UnboundedSender<UpdateRequest>,
    says: Arc<Mutex<Says>>,
    ends: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct Says {
    /// The zones with a lane.
    signed: Vec<String>,
    /// The zones whose requests go on.
    free: Vec<String>,
    /// The requests that began, and those that ended, each by its zone and its number.
    began: Vec<String>,
    ended: Vec<String>,
}

impl Applier {
    fn new<const N: usize>(signed: [&str; N]) -> Self {
        let (channel, receiver) = mpsc::unbounded_channel();
        let says = Arc::new(Mutex::new(Says {
            signed: signed.map(String::from).to_vec(),
            ..Says::default()
        }));
        let (lanes, own) = (Arc::clone(&says), Arc::clone(&says));
        let has_lane = move |zone: &ZoneId| {
            lanes
                .lock()
                .unwrap()
                .signed
                .iter()
                .any(|own| own == zone.as_str())
        };
        let apply = move |request: UpdateRequest| {
            let std::net::IpAddr::V4(sender) = request.sender.address() else {
                unreachable!("each request comes from an IPv4 address")
            };
            let (zone, number) = (request.zone.as_str(), sender.octets()[3]);
            let name = format!("{zone} {number}");
            own.lock().unwrap().began.push(name.clone());
            let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !own.lock().unwrap().free.iter().any(|own| own == zone) {
                assert!(std::time::Instant::now() < end, "{name} is held for good");
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            assert_ne!(number, PANICS, "a panic for a test");
            own.lock().unwrap().ended.push(name);
        };
        let ends = tokio::spawn(answer_by(receiver, has_lane, apply));
        Self {
            channel,
            says,
            ends,
        }
    }

    fn send(&self, zone: &str, number: u8) {
        let (request, answer) = UpdateRequest::new(
            ZoneId::new(zone).unwrap(),
            update(&[], &[("b", &address(number))]),
            zone::Sender::new([192, 0, 2, number].into(), zone::Transport::Stream),
            pipeline::Transport::Tcp,
            tokio::time::Instant::now() + std::time::Duration::from_secs(60),
        );
        // A query that is gone abandons its request.
        std::mem::forget(answer);
        self.channel.send(request).unwrap();
    }

    fn frees(&self, zone: &str) {
        self.says.lock().unwrap().free.push(zone.to_owned());
    }

    /// Wait until `name` is among the requests that `which` gives.
    async fn waits(&self, which: fn(&Says) -> &Vec<String>, name: &str) {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !which(&self.says.lock().unwrap())
            .iter()
            .any(|own| own == name)
        {
            assert!(std::time::Instant::now() < end, "{name} does not come");
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    }

    /// The requests of `zone` that ended, in order.
    fn ended(&self, zone: &str) -> Vec<u8> {
        let says = self.says.lock().unwrap();
        let own = says.ended.iter().filter_map(|name| name.split_once(' '));
        own.filter(|(of, _)| *of == zone)
            .map(|(_, number)| number.parse().unwrap())
            .collect()
    }

    async fn stops(self) -> Arc<Mutex<Says>> {
        drop(self.channel);
        self.ends.await.unwrap();
        self.says
    }
}

/// An update of a signed zone is held. One of another signed zone and one of a zone that is not signed
/// end beside it. The later ones of its own zone wait, also once the zone is not signed any more, and
/// end in their order, one after a panic too. The loop returns after the last one.
/// Breaks: a request of a zone with a lane asks whether the zone is signed. A lane ends with a panic.
/// The loop does not wait for each lane.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_update_of_a_signed_zone_holds_no_other_zone() {
    let applier = Applier::new(["a-test", "b-test"]);
    applier.send("a-test", 1);
    applier.waits(|says| &says.began, "a-test 1").await;
    applier.frees("b-test");
    applier.frees("plain-test");
    for number in [PANICS, 2, 3] {
        applier.send("a-test", number);
    }
    applier.send("b-test", 1);
    applier.send("plain-test", 1);
    applier.waits(|says| &says.ended, "b-test 1").await;
    applier.waits(|says| &says.ended, "plain-test 1").await;
    applier.says.lock().unwrap().signed.clear();
    applier.send("a-test", 4);
    applier.send("plain-test", 2);
    applier.waits(|says| &says.ended, "plain-test 2").await;
    assert_eq!(applier.says.lock().unwrap().began.len(), 4);
    assert!(applier.ended("a-test").is_empty());
    applier.frees("a-test");
    let says = applier.stops().await;
    let says = says.lock().unwrap();
    let own = says.ended.iter().filter(|name| name.starts_with("a-test"));
    assert!(own.eq(["a-test 1", "a-test 2", "a-test 3", "a-test 4"]));
}

/// Eight signed zones have two updates each, and a ninth has one. One of the eight goes on. The update of
/// the ninth begins before its second one, which still comes.
/// Break: a lane stays with its zone while it has more.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_zone_gives_its_lane_to_the_one_that_waits() {
    let zones: [String; LANES + 1] = std::array::from_fn(|zone| format!("z{zone}-test"));
    let applier = Applier::new(std::array::from_fn::<_, { LANES + 1 }, _>(|zone| {
        &*zones[zone]
    }));
    let (busy, ninth) = (&zones[0], &zones[LANES]);
    for zone in &zones[..LANES] {
        applier.send(zone, 1);
        applier.send(zone, 2);
    }
    applier.send(ninth, 1);
    // The loop has each request before it once this one ended.
    applier.frees("plain-test");
    applier.send("plain-test", 1);
    applier.waits(|says| &says.ended, "plain-test 1").await;
    applier.frees(busy);
    let second = format!("{busy} 2");
    applier
        .waits(|says| &says.began, &format!("{ninth} 1"))
        .await;
    assert!(!applier.says.lock().unwrap().began.contains(&second));
    applier.frees(ninth);
    applier.waits(|says| &says.ended, &second).await;
    assert_eq!(applier.ended(busy), [1, 2]);
    for zone in &zones[1..LANES] {
        applier.frees(zone);
    }
    let says = applier.stops().await;
    assert_eq!(says.lock().unwrap().ended.len(), 2 * LANES + 2);
}

/// Each lane has an update that is held. The updates of a ninth signed zone wait, and one of a zone that
/// is not signed ends. The first lane that is empty takes the ninth zone. A zone whose lane ended gets a
/// new one.
/// Breaks: there is no bound. A zone that waits gets no lane.
#[tokio::test(flavor = "multi_thread")]
async fn a_zone_waits_where_each_lane_is_taken() {
    let zones: [String; LANES + 1] = std::array::from_fn(|zone| format!("z{zone}-test"));
    let applier = Applier::new(std::array::from_fn::<_, { LANES + 1 }, _>(|zone| {
        &*zones[zone]
    }));
    for zone in &zones {
        applier.send(zone, 1);
    }
    let ninth = &zones[LANES];
    applier.send(ninth, 2);
    applier.frees(ninth);
    applier.frees("plain-test");
    applier.send("plain-test", 1);
    applier.waits(|says| &says.ended, "plain-test 1").await;
    for zone in &zones[..LANES] {
        applier
            .waits(|says| &says.began, &format!("{zone} 1"))
            .await;
    }
    assert!(applier.ended(ninth).is_empty());
    applier.frees(&zones[3]);
    applier
        .waits(|says| &says.ended, &format!("{ninth} 2"))
        .await;
    assert_eq!(applier.ended(ninth), [1, 2]);
    applier.send(&zones[3], 2);
    applier
        .waits(|says| &says.ended, &format!("{} 2", zones[3]))
        .await;
    for zone in &zones[..LANES] {
        applier.frees(zone);
    }
    let says = applier.stops().await;
    assert_eq!(says.lock().unwrap().ended.len(), LANES + 4);
}
