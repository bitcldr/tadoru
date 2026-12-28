//! The rollover of the ZSK in the looks: the time that its waits get, the start and the steps that a
//! look gives, and the queue of them.

use signer::{
    KeyFileId, ParentSeen, RolloverChoice, RolloverFacts, RolloverGoal, SeenServers, ZoneAnswers,
    ZoneSeen, active_zsk, judge_rollover,
};
use state::{GoalChoice, SaidFact};

use super::super::rollover::{Next, row_kind};
use super::super::rows::{Rows, Writer, wait_look};
use super::super::steps::{Steps, Work};
use super::*;

mod why;

impl Host {
    /// A zone clock whose waits also go by this host, so time passes for them with no change of a row.
    fn whole_clock(&self, dir: &std::path::Path, boot: u8) -> Arc<SharedClock> {
        let clock = Arc::into_inner(self.clock(dir)).unwrap();
        let raw = self.clone();
        let raw = move || raw.0.lock().unwrap().boot();
        Arc::new(clock.with_boot_for_tests([boot; 16], raw))
    }
}

impl Disk {
    fn asked(&self) -> Vec<Asked> {
        self.rollover.lock().unwrap().asked.clone()
    }
}

impl Net {
    /// Have each server serve the version of `file` from now on.
    fn serve(&self, file: &KeyFile) {
        let keys = file.keys().iter().map(|key| key.key().dnskey().clone());
        *self.keys.lock().unwrap() = keys.collect();
        *self.signers.lock().unwrap() = signers_of(file);
    }
}

/// A KSK and one ZSK.
fn split() -> KeyFile {
    key_file(&[
        (KeyRole::Ksk, RolloverState::Active),
        (KeyRole::Zsk, RolloverState::Active),
    ])
}

/// The same after the new ZSK took the place of the old one.
fn replaced() -> KeyFile {
    key_file(&[
        (KeyRole::Ksk, RolloverState::Active),
        (KeyRole::Zsk, RolloverState::Active),
        (KeyRole::Zsk, RolloverState::Outgoing),
    ])
}

/// The goal that a person chose, with the number 4.
fn goal(choice: GoalChoice) -> SigningRollover {
    SigningRollover {
        apex: b"\x07example\x04test\x00".to_vec(),
        choice,
        goal: 4,
        since: UnixSeconds::new(1),
    }
}

fn ms(length: Duration) -> u64 {
    u64::try_from(length.as_millis()).unwrap()
}

/// A host, its clock and a store of a zone with the keys of `file`, each server of `shows` asked.
struct Lab {
    _dir: tempfile::TempDir,
    host: Host,
    clock: Arc<SharedClock>,
    network: Arc<Net>,
    store: Arc<Disk>,
}

impl Lab {
    fn new(file: KeyFile, shows: &[(u8, Shows)]) -> Self {
        let (dir, host) = (tempfile::tempdir().unwrap(), Host::new());
        Self {
            clock: host.whole_clock(dir.path(), 5),
            network: Net::new(&file, shows),
            store: Disk::new(Some(Held {
                ready: first_ds_key(&file).ok(),
                ..held(file)
            })),
            host,
            _dir: dir,
        }
    }

    async fn look(&self, by: Duration) -> look::Looked {
        look_once(&self.network, &self.store, &self.host, &self.clock, by).await
    }

    fn show(&self, server: usize, shows: Shows) {
        self.network.shows.lock().unwrap()[server].1 = shows;
    }

    fn row(&self, kind: WaitKind) -> SigningWait {
        let held = self.store.held.lock().unwrap();
        let mut rows = held.as_ref().unwrap().waits.iter();
        rows.find(|row| row.kind == kind).unwrap().clone()
    }

    /// Let the time pass until the task asks for a start or a step, a week at most.
    async fn until_asked(&self) {
        for _ in 0..7 * 24 * 60 {
            if !self.store.asked().is_empty() {
                return;
            }
            self.host.pass(MINUTE);
            tokio::time::advance(MINUTE).await;
            for _ in 0..4 {
                tokio::task::spawn_blocking(|| {}).await.unwrap();
            }
        }
        panic!("no start and no step in a week");
    }

    fn start(&self) -> SigningLooking {
        let (network, store) = (Arc::clone(&self.network), Arc::clone(&self.store));
        started(network, store, Arc::clone(&self.clock), Arc::default())
    }
}

/// The wait of each step begins at a look that confirms, gets the time between two such looks, and
/// gives its step once the whole time is there, with the row as the last write left it.
/// Breaks: a wait begins at a silent look. The step comes with time left.
#[tokio::test]
async fn a_whole_wait_of_a_rollover_gives_its_step() {
    let lengths = Lengths::default();
    for (file, kind, length) in [
        (rolling(), WaitKind::Dnskey, lengths.dnskey),
        (replaced(), WaitKind::Signature, lengths.signature),
    ] {
        let zsk = active_zsk(&file).unwrap();
        let lab = Lab::new(file, &[(1, Shows::Silent)]);
        let found = lab.look(Duration::ZERO).await;
        assert!(matches!(found.next, Next::Nothing) && lab.store.wait().is_none());
        lab.show(0, Shows::Keys);
        lab.look(HOUR).await;
        assert_eq!(
            (lab.row(kind).proved_ms, lab.row(kind).needed_ms),
            (0, ms(length))
        );

        let mut passed = Duration::ZERO;
        while passed < length {
            let found = lab.look(HOUR).await;
            assert!(matches!(found.next, Next::Nothing), "{passed:?}");
            passed += HOUR;
        }
        // A look takes a part of the time off, because the crystal of a host can be fast.
        let found = lab.look(HOUR).await;
        let Next::Step(ready) = found.next else {
            panic!("no step after {passed:?}: {:?}", lab.row(kind));
        };
        assert_eq!(ready.ask().waits, [lab.row(kind)]);
        assert!(found.waits_run);
        let ages = lab.store.rollover.lock().unwrap().ages.clone();
        assert!(!ages.is_empty() && ages.iter().all(|age| *age == zsk));
    }
}

/// With no rollover, a look asks for a start, which knows itself whether the ZSK is due. A zone with a
/// CSK alone has none, and neither has one whose KSK changes.
/// Break: a change of the KSK is taken for one of the ZSK.
#[tokio::test]
async fn a_look_asks_for_a_start_where_a_zsk_can_change() {
    for (file, starts) in [(split(), true), (csk(), false), (doubled(), false)] {
        let lab = Lab::new(file, &[(1, Shows::Keys)]);
        let found = lab.look(Duration::ZERO).await;
        assert_eq!(matches!(found.next, Next::Start), starts);
    }
    // Once a person chose where it goes, a change of the KSK waits too, and not here.
    let lab = Lab::new(doubled(), &[(1, Shows::Keys)]);
    lab.store.rollover.lock().unwrap().goal = Some(goal(GoalChoice::Finish));
    let found = lab.look(Duration::ZERO).await;
    assert!(matches!(found.next, Next::Nothing));
    assert_eq!(lab.store.wait(), None);
}

/// A frozen zone takes no start and no step, and its wait counts none of the time of the freeze.
/// Break: a freeze is not asked.
#[tokio::test]
async fn a_frozen_zone_takes_no_step_and_counts_no_time() {
    let frozen = zone::journal::Frozen {
        sequence: 1,
        serial: Serial::new(SERIAL),
        since: 1,
    };
    let lab = Lab::new(split(), &[(1, Shows::Keys)]);
    lab.store.rollover.lock().unwrap().frozen = Some(frozen);
    let found = lab.look(Duration::ZERO).await;
    assert!(matches!(found.next, Next::Nothing));

    let lab = Lab::new(rolling(), &[(1, Shows::Keys)]);
    lab.look(Duration::ZERO).await;
    lab.look(HOUR).await;
    let before = lab.row(WaitKind::Dnskey).proved_ms;
    assert!(before > 0);
    lab.store.rollover.lock().unwrap().frozen = Some(frozen);
    lab.look(HOUR).await;
    let found = lab.look(100 * HOUR).await;
    assert!(matches!(found.next, Next::Nothing));
    lab.store.rollover.lock().unwrap().frozen = None;
    lab.look(HOUR).await;
    assert_eq!(lab.row(WaitKind::Dnskey).proved_ms, before);
    lab.look(HOUR).await;
    assert!(lab.row(WaitKind::Dnskey).proved_ms > before);
}

/// Two rows of one key file have different serials, and a server is behind the newer one. The wait of
/// that one starts again, although the server is current for the other one.
/// Break: each wait takes the serial of the first row.
#[tokio::test]
async fn each_wait_counts_by_its_own_serial() {
    let lab = Lab::new(replaced(), &[(1, Shows::Behind(SERIAL - 1))]);
    {
        let mut held = lab.store.held.lock().unwrap();
        let held = held.as_mut().unwrap();
        let first = first_wait(&held.file, HOUR);
        held.waits = vec![
            SigningWait {
                serial: Some(SERIAL - 2),
                ..first.clone()
            },
            SigningWait {
                kind: WaitKind::Signature,
                ..first
            },
        ];
    }
    for _ in 0..3 {
        lab.look(HOUR).await;
        let row = lab.row(WaitKind::Signature);
        assert_eq!(
            (row.serial, row.proved_ms, row.boot_id),
            (Some(SERIAL), 0, [0; 16])
        );
    }
    lab.show(0, Shows::Keys);
    lab.look(HOUR).await;
    assert_eq!(lab.row(WaitKind::Signature).proved_ms, 0);
    lab.look(HOUR).await;
    assert!(lab.row(WaitKind::Signature).proved_ms > 0);
}

/// A server that is silent, and of which a person said that it is current, cuts no wait: its wait gets
/// the time from look to look. The time before the word does not count. What the server then shows
/// counts against the word.
/// Breaks: such a server is one that did not confirm. An answer of it does not count.
#[tokio::test]
async fn a_stated_server_cuts_no_wait() {
    let lab = Lab::new(rolling(), &[(1, Shows::Keys), (2, Shows::Silent)]);
    lab.look(HOUR).await;
    assert!(lab.store.wait().is_none());
    let key_identity = *lab.store.look().file.identity().octets();
    lab.store.rollover.lock().unwrap().facts = vec![SigningFact {
        apex: b"\x07example\x04test\x00".to_vec(),
        fact: SaidFact::Server(at(2)),
        key_identity,
        serial: SERIAL,
        goal: 0,
        number: 1,
        at: UnixSeconds::new(1),
    }];
    lab.look(HOUR).await;
    assert_eq!(lab.row(WaitKind::Dnskey).proved_ms, 0);
    for hours in 1..4 {
        lab.look(HOUR).await;
        let proved = lab.row(WaitKind::Dnskey).proved_ms;
        assert!(proved > ms(hours * HOUR) - ms(MINUTE), "{hours}: {proved}");
    }
    lab.show(1, Shows::NoKeys);
    lab.look(HOUR).await;
    assert_eq!(lab.row(WaitKind::Dnskey).proved_ms, 0);
}

/// The host boots between two looks, and its clock is already past the time of the last look. The time
/// between them does not count, by the id of the boot alone: here each server confirmed at the look
/// before, which a new process would not know.
/// Break: the clock takes a look of another boot for one of this boot.
#[tokio::test]
async fn a_boot_costs_the_time_since_the_last_look() {
    let mut lab = Lab::new(rolling(), &[(1, Shows::Keys)]);
    lab.look(Duration::ZERO).await;
    lab.look(HOUR).await;
    let before = lab.row(WaitKind::Dnskey).proved_ms;
    assert!(before > 0);
    let dir = tempfile::tempdir().unwrap();
    lab.clock = lab.host.whole_clock(dir.path(), 6);
    lab.look(HOUR).await;
    assert_eq!(lab.row(WaitKind::Dnskey).proved_ms, before);
    lab.look(HOUR).await;
    assert!(lab.row(WaitKind::Dnskey).proved_ms > before);
}

/// A row of the same kind that is whole, but of another key file, version, goal or restore, says nothing
/// of the step of now: no step comes, and the wait begins at this look with no time.
/// Breaks: the key file, the version or the goal is not compared. The restore is compared twice, here and
/// in the wait, so it takes both.
#[tokio::test]
async fn a_row_of_another_step_says_nothing() {
    type Change = fn(&mut SigningWait);
    let changes: [(&str, Change); 4] = [
        ("key file", |row| row.key_identity = Some([9; 32])),
        ("version", |row| row.serial = Some(SERIAL - 1)),
        ("goal", |row| row.goal = 7),
        ("restore", |row| {
            row.restore = Some(state::RestoreId::new([9; 16]));
        }),
    ];
    for (what, change) in changes {
        let lab = Lab::new(rolling(), &[(1, Shows::Keys)]);
        {
            let mut held = lab.store.held.lock().unwrap();
            let held = held.as_mut().unwrap();
            let mut row = first_wait(&held.file, 2 * WEEK);
            change(&mut row);
            held.waits = vec![row];
        }
        let found = lab.look(HOUR).await;
        assert!(matches!(found.next, Next::Nothing), "{what}");
        let row = lab.row(WaitKind::Dnskey);
        assert_eq!((row.proved_ms, row.serial), (0, Some(SERIAL)), "{what}");
        assert_eq!((row.goal, row.restore), (0, None), "{what}");
    }
}

/// A server that comes into the list was not asked before, so it can have shown the old keys until now.
/// The wait keeps its time and counts none of the time since the last look.
/// Break: a new server cuts nothing.
#[tokio::test]
async fn a_new_server_cuts_the_time_since_the_last_look() {
    let lab = Lab::new(rolling(), &[(1, Shows::Keys)]);
    lab.look(Duration::ZERO).await;
    lab.look(HOUR).await;
    let before = lab.row(WaitKind::Dnskey).proved_ms;
    (lab.network.shows.lock().unwrap()).push((at(2), Shows::Keys));
    lab.look(HOUR).await;
    assert_eq!(lab.row(WaitKind::Dnskey).proved_ms, before);
    lab.look(HOUR).await;
    assert!(lab.row(WaitKind::Dnskey).proved_ms > before);
}

/// A server that shows the old keys starts the wait again also where a person chose a goal: the mark
/// comes first, then the row.
/// Break: only a row with no goal starts again at once.
#[tokio::test]
async fn an_old_answer_starts_the_wait_of_a_goal_again() {
    let lab = Lab::new(rolling(), &[(1, Shows::Keys)]);
    lab.store.rollover.lock().unwrap().goal = Some(goal(GoalChoice::Cancel));
    lab.look(Duration::ZERO).await;
    lab.look(HOUR).await;
    let row = lab.row(WaitKind::Signature);
    assert!(row.proved_ms > 0 && row.goal == 4, "{row:?}");
    lab.show(0, Shows::NoKeys);
    lab.look(HOUR).await;
    let wrote = lab.store.wrote();
    assert!(
        wrote.contains(&Wrote::Coming(WaitKind::Signature)),
        "{wrote:?}"
    );
    let row = lab.row(WaitKind::Signature);
    assert_eq!((row.proved_ms, row.boot_id, row.goal), (0, [0; 16], 4));
}

/// The TTL of the old DS rises while its wait runs: the row gets the longer length and keeps its time.
/// A look with the TTL of before does not make it shorter again.
/// Break: the row keeps its old length.
#[test]
fn a_risen_ttl_makes_a_running_wait_longer() {
    let algorithm = NewKeyAlgorithm::Ed25519;
    let key = |state| StoredKey::generate(algorithm, KeyRole::Csk, state).unwrap();
    let keys = vec![key(RolloverState::Active), key(RolloverState::Incoming)];
    let apex = name("example.test");
    let file = KeyFile::new(1, &apex, algorithm.into(), KeyMode::Csk, keys).unwrap();
    let lab = Lab::new(file, &[(1, Shows::Keys)]);
    let zone = Arc::new(lab.store.look());
    let (writes, _written) = mpsc::channel(1);
    let writer = Writer {
        store: Arc::clone(&lab.store),
        clock: Arc::clone(&lab.clock),
        zone: Arc::clone(&zone),
        debts: lab.store.debts.clone(),
        began: lab.store.debts.last(),
        writes,
    };
    let mut rows = Rows::of(&zone);
    let named = zone.file.keys()[1].key().ds(&apex).unwrap();
    let shown = signer::ParentServerSeen::Names(signer::DsSet::new(vec![named]).unwrap());
    let goal = RolloverGoal {
        choice: RolloverChoice::Finish,
        number: 1,
    };
    let mut run = |days: u32| {
        let parent = ParentSeen {
            now: SeenServers {
                is_listed: true,
                is_ended: true,
                servers: vec![(at(100), shown.clone())],
            },
            largest_ttl: Some(days * 24 * 60 * 60),
            is_ttl_unknown: false,
        };
        let seen = ZoneSeen {
            servers: SeenServers::<ZoneAnswers> {
                is_listed: true,
                is_ended: true,
                servers: Vec::new(),
            },
            without_key: Vec::new(),
            not_ended: Vec::new(),
            lacks_parent_alone: false,
        };
        let facts = RolloverFacts {
            file: &zone.file,
            brought: Some(Serial::new(SERIAL)),
            goal: Some(goal),
            zone: &seen,
            parent: &parent,
            stated: &[],
            ready: zone.ready,
            is_new_zsk_unused: false,
            lengths: Lengths::default(),
        };
        let judged = judge_rollover(&facts).unwrap();
        let mut needs = judged.needs().iter();
        let need = needs
            .find(|need| row_kind(need.kind()) == WaitKind::Ds)
            .unwrap();
        lab.host.pass(HOUR);
        writer
            .run_need(&mut rows, need, wait_look(&lab.clock), false)
            .unwrap()
    };
    let day = 24 * HOUR;
    assert_eq!(run(1).needed_ms, ms(7 * day));
    let before = run(1);
    let longer = run(7);
    assert_eq!(longer.needed_ms, ms(10 * day));
    assert!(before.proved_ms > 0 && longer.proved_ms > before.proved_ms);
    assert_eq!(run(1).needed_ms, ms(10 * day));
}

/// The task starts a rollover and takes both steps of it, each one after its wait, and then the zone is
/// idle again.
/// Break: a look that gives a step is dropped.
#[tokio::test(start_paused = true)]
async fn the_task_rolls_a_zsk_from_its_start_to_its_end() {
    let lab = Lab::new(split(), &[(1, Shows::Keys)]);
    let files = [rolling(), replaced(), split()];
    // The servers follow each new version at once.
    let nets: Vec<_> = files
        .iter()
        .map(|file| (file.identity(), copy(file)))
        .collect();
    lab.store.rollover.lock().unwrap().gives = files.into_iter().map(Ok).collect();
    let looking = lab.start();
    let mut files = vec![lab.store.look().file.identity()];
    for _ in 0..12 * 24 {
        pass(&lab.host, HOUR).await;
        let now = lab.store.look().file.identity();
        if files.last() != Some(&now) {
            files.push(now);
            let (_, file) = nets.iter().find(|(of, _)| *of == now).unwrap();
            lab.network.serve(file);
        }
    }
    looking.stop().await;
    let expected: Vec<KeyFileId> = nets.iter().map(|(of, _)| *of).collect();
    assert_eq!(files[1..], expected);
    let asked = lab.store.asked();
    let waits: Vec<Vec<WaitKind>> = (asked.iter())
        .filter_map(|asked| match asked {
            Asked::Step(waits) => Some(waits.iter().map(|wait| wait.kind).collect()),
            Asked::Start => None,
        })
        .collect();
    assert_eq!(waits, [[WaitKind::Dnskey], [WaitKind::Signature]]);
    assert_eq!(asked[0], Asked::Start);
}

/// While a step signs the zone, a look at the same zone runs, and what it sees takes the time of a wait
/// away before the step ends.
/// Break: no look begins at a zone whose step runs.
#[tokio::test(start_paused = true)]
async fn a_step_delays_no_write_that_takes_time_away() {
    let lab = Lab::new(rolling(), &[(1, Shows::Keys)]);
    lab.store.held.lock().unwrap().as_mut().unwrap().waits = Vec::new();
    let (release, barrier) = std::sync::mpsc::channel();
    *lab.store.step_barrier.lock().unwrap() = Some(barrier);
    let looking = lab.start();
    lab.until_asked().await;
    assert!(lab.row(WaitKind::Dnskey).proved_ms > 0);
    lab.show(0, Shows::NoKeys);
    let mut minutes = 0;
    while lab.row(WaitKind::Dnskey).proved_ms > 0 && minutes < 3 * 60 {
        lab.host.pass(MINUTE);
        tokio::time::advance(MINUTE).await;
        for _ in 0..4 {
            tokio::task::spawn_blocking(|| {}).await.unwrap();
        }
        minutes += 1;
    }
    let row = lab.row(WaitKind::Dnskey);
    release.send(()).unwrap();
    assert_eq!(row.proved_ms, 0, "the look waited for the step");
    looking.stop().await;
}

/// The stop of the task waits for the step that runs, up to its bound.
/// Break: a step holds no sender of the writes.
#[tokio::test(start_paused = true)]
async fn the_stop_waits_for_a_step_that_runs() {
    let lab = Lab::new(split(), &[(1, Shows::Keys)]);
    let (release, barrier) = std::sync::mpsc::channel();
    *lab.store.step_barrier.lock().unwrap() = Some(barrier);
    let looking = lab.start();
    lab.until_asked().await;
    let stopping = tokio::spawn(looking.stop());
    for _ in 0..20 {
        tokio::task::spawn_blocking(|| {}).await.unwrap();
    }
    assert!(!stopping.is_finished());
    release.send(()).unwrap();
    stopping.await.unwrap();
}

fn no_step() -> NotRolled {
    NotRolled::LookAgain(String::from("the test"))
}

/// A step that fails twice in a row waits before its next try, longer after each failure and a day at
/// most. The wait goes with the step: another key file has none.
/// Breaks: no wait. The wait does not grow. The wait stays for the next key file.
#[tokio::test(start_paused = true)]
async fn a_step_that_fails_again_waits_for_its_next_try() {
    let (store, (writes, _written)) = (Disk::new(Some(held(split()))), mpsc::channel(1));
    let (file, other) = (split().identity(), split().identity());
    let mut steps = Steps::default();
    let (begun, mut tries) = (Instant::now(), Vec::new());
    // A look that comes each minute, which is more often than any look of the task.
    while begun.elapsed() < Duration::from_secs(7 * 24 * 60 * 60) {
        store.rollover.lock().unwrap().gives = [Err(no_step())].into();
        let before = store.asked().len();
        steps.add(Work::Start(own(), file));
        steps.begin(&store, &writes);
        if tokio::time::timeout(MINUTE, steps.ended()).await.is_ok() {
            assert_eq!(store.asked().len(), before + 1);
            tries.push(begun.elapsed());
            tokio::time::advance(MINUTE).await;
        }
    }
    let gaps: Vec<u64> = (tries.windows(2))
        .map(|two| (two[1] - two[0]).as_secs().div_ceil(60 * 60))
        .collect();
    assert_eq!(gaps[..6], [1, 2, 4, 8, 16, 24], "{gaps:?}");
    assert!(gaps[6..].iter().all(|hours| *hours == 24), "{gaps:?}");

    steps.add(Work::Start(own(), other));
    steps.begin(&store, &writes);
    let ran = tokio::time::timeout(MINUTE, steps.ended()).await;
    assert!(ran.is_ok(), "the other key file waits too");
}

/// A start that is not due ends the row of failures, so a later failure is the first one again.
/// Break: such a start leaves the count.
#[tokio::test(start_paused = true)]
async fn a_start_that_is_not_due_forgets_the_failures() {
    let (store, (writes, _written)) = (Disk::new(Some(held(split()))), mpsc::channel(1));
    let file = split().identity();
    let mut steps = Steps::default();
    for gives in [
        no_step(),
        no_step(),
        NotRolled::NotDue,
        no_step(),
        no_step(),
    ] {
        let before = store.asked().len();
        store.rollover.lock().unwrap().gives = [Err(gives)].into();
        steps.add(Work::Start(own(), file));
        steps.begin(&store, &writes);
        let ran = tokio::time::timeout(MINUTE, steps.ended()).await;
        assert!(ran.is_ok() && store.asked().len() == before + 1, "{before}");
        // The second failure in a row waits, and here the time for that passes.
        if before == 1 {
            tokio::time::advance(2 * HOUR).await;
        }
    }
}

/// One start or step runs at a time, in the order of the queue. A new look at a zone takes what waits
/// for it out of the queue, and so does a read that does not give the zone.
/// Breaks: two run at once. The place in the queue stays.
#[tokio::test(start_paused = true)]
async fn one_step_runs_at_a_time() {
    let (store, (writes, _written)) = (Disk::new(Some(held(split()))), mpsc::channel(1));
    let file = split().identity();
    let zone = |id: &str| ZoneId::new(id).unwrap();
    let mut steps = Steps::default();
    let (release, barrier) = std::sync::mpsc::channel();
    *store.step_barrier.lock().unwrap() = Some(barrier);
    for id in ["a", "b", "c", "d"] {
        steps.add(Work::Start(zone(id), file));
    }
    for _ in 0..3 {
        steps.begin(&store, &writes);
        while store.asked().is_empty() {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(store.asked().len(), 1);
    steps.drop_waiting(&zone("b"));
    steps.keep(|zone| zone.as_str() != "c");
    release.send(()).unwrap();
    steps.ended().await;
    steps.begin(&store, &writes);
    steps.ended().await;
    steps.begin(&store, &writes);
    assert!(tokio::time::timeout(MINUTE, steps.ended()).await.is_err());
    assert_eq!(store.asked().len(), 2);
}

/// A zone whose ZSK is due and has an RSA key says so once in the log, at whatever number of looks. It
/// says so again for another key file.
/// Break: each look says it.
#[tokio::test]
async fn a_zone_that_needs_an_rsa_key_says_so_once() {
    let (store, (writes, _written)) = (Disk::new(Some(held(split()))), mpsc::channel(1));
    let kept = crate::aname::testing::Kept::default();
    let _guard = tracing::subscriber::set_default(kept.subscriber(tracing::Level::WARN));
    let mut steps = Steps::default();
    let warnings = || kept.text().matches("imports the next one").count();
    for (file, expected) in [(split().identity(), 1), (split().identity(), 2)] {
        for _ in 0..10 {
            store.rollover.lock().unwrap().gives = [Err(NotRolled::Rsa)].into();
            steps.add(Work::Start(own(), file));
            steps.begin(&store, &writes);
            steps.ended().await;
        }
        assert_eq!(warnings(), expected, "{}", kept.text());
    }
    assert_eq!(store.asked().len(), 20);
}
