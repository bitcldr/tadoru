//! The rest of the scratch root on loopback: two withdraws in a row, a new serial, an expiry, a
//! refused copy, two restarts, and the copies that the try refuses. Each test has its own server
//! and its own directories.
//!
//! A refresh ask meets a floor of a minute from the start of the last try, `full` too, so each test
//! that asks again waits for it.

use super::scratch::name;
use super::*;

impl Rig {
    /// Ask the task for a whole transfer of the local root. Inside the floor of an ask, wait for
    /// its end and ask again. The whole exchange, each send and each reply included, ends within
    /// 90 seconds. The ask must start a try.
    pub(super) async fn ask_again(&self) {
        let end = tokio::time::Instant::now() + Duration::from_secs(90);
        let exchange = async {
            loop {
                let (answer, answered) = tokio::sync::oneshot::channel();
                self.asks
                    .as_ref()
                    .unwrap()
                    .send(zone::RefreshAsk {
                        zone: root_id(),
                        full: true,
                        root: Some((self.live.local_root().since()).value()),
                        apex: None,
                        reply: Box::new(move |asked| answer.send(asked).is_ok()),
                    })
                    .await
                    .unwrap();
                match answered.await.unwrap() {
                    zone::RefreshAsked::Started { .. } => return,
                    zone::RefreshAsked::InsideFloor { next_refresh_at }
                    | zone::RefreshAsked::Running { next_refresh_at } => {
                        let wait = next_refresh_at
                            .duration_since(SystemTime::now())
                            .unwrap_or_default();
                        tokio::time::sleep(wait + Duration::from_millis(200)).await;
                    }
                    other => panic!("the ask started no try: {other:?}"),
                }
            }
        };
        tokio::time::timeout_at(end, exchange)
            .await
            .expect("the refresh ask started a try within 90 seconds");
    }

    /// The words of the last try of the local root that ended, once a try after `after` ended. They
    /// start with the address of the source.
    async fn last_try_after(&self, after: SystemTime) -> String {
        let copies = self.copies.as_ref().unwrap();
        let came = within(Duration::from_secs(30), || {
            copies.tries().zones.get(&root_id()).is_some_and(|tried| {
                !tried.running
                    && tried
                        .last_try
                        .as_ref()
                        .is_some_and(|last| last.at() >= after)
            })
        })
        .await;
        assert!(came, "no try ended: {:?}", copies.tries().zones);
        let tries = copies.tries();
        tries.zones[&root_id()]
            .last_try
            .as_ref()
            .unwrap()
            .detail()
            .to_owned()
    }

    /// A stop of this server, then a start over its directory as a new process: a new manager, a
    /// new `Live`, a new reload with a new slot, and `gate`. The source and the servers stay.
    fn restarted(mut self, runtime: &tokio::runtime::Runtime, gate: Arc<ClockGate>) -> Self {
        if let Some(watching) = self.watching.take() {
            runtime.block_on(watching.stop());
        }
        if let Some(snapshots) = self.snapshots.take() {
            snapshots.stop(runtime);
        }
        let Self {
            dir,
            manager,
            live,
            reload,
            servers,
            source,
            scratch,
            ..
        } = self;
        let weak = Arc::downgrade(&manager);
        drop((manager, live, reload));
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while weak.strong_count() > 0 {
            assert!(
                std::time::Instant::now() < end,
                "the manager outlives the stop"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let start = Start {
            gate,
            ..Start::new(Fault::None, Task::Of, Loop::Binary)
        };
        Self::boot(runtime, dir, (scratch, source, servers), start)
    }
}

/// Two withdraws in a row, each with its flush and its delete. Between them every store is
/// flushed, so no good answer, link or cut of the question asked again hides the broken DS set of
/// the second copy. Break: the loop runs one action and ends.
#[test]
fn two_withdraws_in_a_row_each_flush_and_delete() {
    let runtime = runtime();
    let rig = Rig::start(
        &runtime,
        Start::new(Fault::BrokenDs, Task::WithAsks, Loop::Binary),
    );
    runtime.block_on(async {
        rig.until_in_force(SERIAL).await;
        for (serial, count) in [(SERIAL, 1), (SERIAL + 1, 2)] {
            if serial != SERIAL {
                rig.source.serve(rig.scratch.zone(serial, Fault::BrokenDs));
                rig.ask_again().await;
                rig.until_in_force(serial).await;
            }
            let net = rig.ask("www.net.", RecordType::A, AD).await;
            assert_eq!(net.rcode(), Rcode::NOERROR);
            assert!(rig.cached("www.net."), "{serial}");
            rig.plant_snapshot();
            let www = rig.ask("www.com.", RecordType::A, AD).await;
            assert!(www.flags.authentic_data(), "{serial}");
            assert_eq!(rig.withdrawn(), count);
            assert!(
                within(Duration::from_secs(5), || !rig.snapshot_file().exists()).await,
                "withdraw {count} left the snapshot"
            );
            assert!(!rig.cached("www.net."), "withdraw {count} left the answer");
            // What the question asked again proved from the root server goes too.
            rig.flush();
        }
    });
}

/// A new serial with a new TLD. Before it, `org. DS` is NXDOMAIN from the copy. The source
/// moves to a root with `org`, an ask loads it, and after a flush of every store the same question
/// is a NODATA from the copy with the NSEC of `org`, Secure. The root server is asked nothing.
/// Break: the join of the try keeps the old index installed.
#[test]
fn a_new_serial_is_read_after_a_refresh() {
    let runtime = runtime();
    let rig = Rig::start(
        &runtime,
        Start::new(Fault::None, Task::WithAsks, Loop::Binary),
    );
    runtime.block_on(async {
        rig.until_in_force(SERIAL).await;
        let before = rig.ask("org.", RecordType::DS, DO).await;
        assert_eq!(before.rcode(), Rcode::NXDOMAIN);
        rig.source
            .serve(rig.scratch.zone(SERIAL + 1, Fault::NewTld));
        rig.ask_again().await;
        rig.until_in_force(SERIAL + 1).await;
        rig.flush();
        let after = rig.ask("org.", RecordType::DS, DO).await;
        assert_eq!(after.rcode(), Rcode::NOERROR, "{after:?}");
        assert!(after.answers.is_empty());
        assert!(after.flags.authentic_data());
        assert!(
            after.authorities.iter().any(|record| {
                record.record_type() == RecordType::NSEC && record.name == name("org.")
            }),
            "{after:?}"
        );
        assert_eq!(rig.servers.root.queries(), 0);
    });
}

/// A copy whose source gives it an EDNS EXPIRE of 6 seconds, then stops answering. The copy is
/// in force at once, and after its deadline the slot reports `expired` and the next question, after
/// a flush of every store, asks the root server. Break: the slot ignores the expiry.
#[test]
fn a_copy_past_its_deadline_sends_the_walk_to_the_root_servers() {
    let runtime = runtime();
    let start = Start {
        expire: Some(6),
        ..Start::new(Fault::None, Task::Of, Loop::Binary)
    };
    let rig = Rig::start(&runtime, start);
    runtime.block_on(async {
        rig.until_in_force(SERIAL).await;
        rig.source.go_silent();
        let came = within(Duration::from_secs(20), || {
            rig.in_force() == Err(Unused::Expired)
        })
        .await;
        assert!(came, "the copy is still in force: {:?}", rig.in_force());
        let read = rig
            .until_read(Duration::from_secs(10), Some("expired"))
            .await;
        assert_eq!(read["reason"], "expired", "{read}");
        assert_eq!(read["in_use"], false, "{read}");
        rig.flush();
        let answer = rig.ask("no-such-tld.", RecordType::A, AD).await;
        assert_eq!(answer.rcode(), Rcode::NXDOMAIN);
        assert!(
            rig.servers.root.queries() > 0,
            "the walk read an expired copy"
        );
    });
}

/// A copy whose glue changed after its digest is refused with `zonemd: digest`, and the copy
/// before it stays in force. Break: the try skips the digest.
#[test]
fn a_copy_with_a_changed_record_keeps_the_copy_before() {
    let runtime = runtime();
    let rig = Rig::start(
        &runtime,
        Start::new(Fault::None, Task::WithAsks, Loop::Binary),
    );
    runtime.block_on(async {
        rig.until_in_force(SERIAL).await;
        rig.source.serve(rig.scratch.zone(SERIAL + 1, Fault::Glue));
        let asked = SystemTime::now();
        rig.ask_again().await;
        let words = rig.last_try_after(asked).await;
        assert!(words.contains(": zonemd: digest, "), "{words}");
        assert_eq!(rig.in_force(), Ok(SERIAL));
    });
}

/// A restart with the copy on the disk and a trusted clock. The copy is in force with no
/// transfer, a signed name is Secure, and a TLD that does not exist is a Secure NXDOMAIN with its
/// NSEC proof, so the RRSIG, NSEC, DNSKEY and DS records of the file read back as their types.
/// Break: the start installs no copy of the book.
#[test]
fn a_restart_puts_the_copy_on_the_disk_in_force() {
    let runtime = runtime();
    let rig = Rig::start(&runtime, Start::new(Fault::None, Task::Of, Loop::Binary));
    runtime.block_on(rig.until_in_force(SERIAL));
    assert_eq!(rig.source.transfers(), 1);
    let rig = rig.restarted(&runtime, trusted());
    runtime.block_on(async {
        rig.until_in_force(SERIAL).await;
        let www = rig.ask("www.com.", RecordType::A, AD).await;
        assert!(www.flags.authentic_data(), "{www:?}");
        let absent = rig.ask("no-such-tld.", RecordType::A, DO).await;
        assert_eq!(absent.rcode(), Rcode::NXDOMAIN);
        assert!(absent.flags.authentic_data());
        assert!(
            absent
                .authorities
                .iter()
                .any(|record| record.record_type() == RecordType::NSEC),
            "{absent:?}"
        );
        assert_eq!(
            rig.source.transfers(),
            1,
            "the restart transferred the root"
        );
        assert_eq!(rig.servers.root.queries(), 0);
    });
}

/// A restart under a clock gate that gives `Unconfirmed`. The copy of the disk is installed,
/// and the walk does not read it: the slot reports `clock`, and a question asks the root server.
/// Break: the slot ignores the verdict of the clock gate.
#[test]
fn a_restart_under_an_unconfirmed_clock_asks_the_root_servers() {
    let runtime = runtime();
    let rig = Rig::start(&runtime, Start::new(Fault::None, Task::Of, Loop::Binary));
    runtime.block_on(rig.until_in_force(SERIAL));
    // No witness, and a grace window of an hour, which `clock_grace_minutes` of the revision
    // shortens to its own 10 minutes.
    let unconfirmed = Arc::new(ClockGate::new(
        SystemTime::now() - Duration::from_secs(86_400),
        std::time::Instant::now(),
        Duration::from_secs(3_600),
    ));
    let rig = rig.restarted(&runtime, unconfirmed);
    runtime.block_on(async {
        let came = within(Duration::from_secs(30), || {
            rig.in_force() == Err(Unused::Clock)
        })
        .await;
        assert!(came, "{:?}", rig.in_force());
        let read = rig.until_read(Duration::from_secs(10), Some("clock")).await;
        assert_eq!(read["reason"], "clock", "{read}");
        rig.flush();
        let _ = rig.ask("no-such-tld.", RecordType::A, AD).await;
        assert!(rig.servers.root.queries() > 0, "the walk read the copy");
    });
}

/// The denial first: a copy with no ZONEMD and a copy signed by a key that no anchor holds are
/// each refused, the slot stays `unloaded`, and a question asks the root server. A copy behind the
/// copy in force is refused as behind, a refusal of the step of the witness, and the copy in force
/// stays. Each case has its own server. Breaks, one for each case: the proof of the apex lets a
/// missing ZONEMD through; the proof of the apex lets a key that no anchor holds through; the
/// witness lets a copy behind it through.
#[test]
fn a_copy_that_the_try_refuses_keeps_the_walk_safe() {
    for (fault, words) in [
        (Fault::NoZonemd, "apex: missing"),
        (Fault::OtherKey, "apex: keys"),
    ] {
        let runtime = runtime();
        let started = SystemTime::now();
        let rig = Rig::start(&runtime, Start::new(fault, Task::Of, Loop::Binary));
        runtime.block_on(async {
            let tried = rig.last_try_after(started).await;
            assert!(
                tried.contains(&format!(": {words}, ")),
                "{fault:?}: {tried}"
            );
            assert_eq!(rig.in_force(), Err(Unused::Unloaded), "{fault:?}");
            let answer = rig.ask("no-such-tld.", RecordType::A, AD).await;
            assert_eq!(answer.rcode(), Rcode::NXDOMAIN);
            assert!(
                rig.servers.root.queries() > 0,
                "{fault:?}: the walk read the copy"
            );
        });
    }
    let runtime = runtime();
    let rig = Rig::start(
        &runtime,
        Start::new(Fault::None, Task::WithAsks, Loop::Binary),
    );
    runtime.block_on(async {
        rig.until_in_force(SERIAL).await;
        rig.source.serve(rig.scratch.zone(SERIAL - 1, Fault::None));
        let asked = SystemTime::now();
        rig.ask_again().await;
        let tried = rig.last_try_after(asked).await;
        assert!(tried.contains(": behind "), "{tried}");
        assert_eq!(rig.in_force(), Ok(SERIAL));
        let _ = rig.ask("no-such-tld.", RecordType::A, AD).await;
        assert_eq!(rig.servers.root.queries(), 0);
    });
}
