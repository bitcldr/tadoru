//! The failure of a copy that left force, in the binary: a copy B took the place of copy A, and a
//! chase that read A meets a set that the root signs failing from it. B stays in force, and the
//! binary flushes the answer cache and deletes the cache snapshot, as for a withdraw of the copy in
//! force.

use super::*;
use resolver::local_root::Installed;

impl Rig {
    /// The copy in force, as the walk reads it, with the anchors and the clock gate of the run.
    fn installed(&self) -> Arc<Installed> {
        let now = SystemTime::now();
        let anchors = self.anchors.load();
        let wall = resolver::Wall::of(self.gate.clock(now, std::time::Instant::now()), now, false);
        self.slot()
            .in_force(
                now,
                Some(Validating {
                    anchors: &anchors,
                    wall,
                }),
            )
            .expect("a copy in force")
    }

    /// A failure of the DS set of `com` read from `copy`, judged `validation`, on a walk that holds
    /// the slot of the run, as a chase of the walk hands it in.
    fn fail(
        &self,
        copy: Arc<Installed>,
        validation: tadoru_core::Validation,
    ) -> resolver::Withdraw {
        let delegations = Arc::clone(&self.reload.walking.lock().unwrap().delegations);
        let walk = resolver::Iteration::new(
            resolver::UpstreamClient::new(),
            delegations,
            resolver::Limits::default(),
        )
        .with_local_root(self.slot());
        let failure = resolver::CopyFailure {
            owner: scratch::name("com."),
            rtype: RecordType::DS,
            fault: tadoru_core::Fault::Signature,
            copy,
        };
        walk.withdraw_copy(&failure, validation)
    }
}

/// How long the flush and the delete of the binary take at most, and how long the control waits.
const ACTED: Duration = Duration::from_secs(5);

/// Copy A answers `www.net.` and a snapshot file stands. A refresh puts copy B at the next serial
/// in force, the answer and the file stay, and B answers `www.com.`. Then a chase that read A
/// fails on it: it answers `Left`, B stays in force, both answers go from the cache, the file
/// goes, and the watch moved once. The control hands in a verdict that keeps the copy: `Kept`,
/// and after the same wait both answers, the file and a watch that did not move stay. Breaks: no
/// move of the watch for a copy that left force; no flush in the action of a move; no delete in
/// the action of a move.
#[test]
fn a_failure_of_a_copy_that_left_force_flushes_the_cache_and_deletes_the_snapshot() {
    for failing in [true, false] {
        let runtime = runtime();
        let rig = Rig::start(
            &runtime,
            Start::new(Fault::None, Task::WithAsks, Loop::Binary),
        );
        runtime.block_on(async {
            rig.until_in_force(SERIAL).await;
            let net = rig.ask("www.net.", RecordType::A, AD).await;
            assert_eq!(net.rcode(), Rcode::NOERROR);
            assert!(rig.cached("www.net."));
            rig.plant_snapshot();
            let a = rig.installed();

            rig.source.serve(rig.scratch.zone(SERIAL + 1, Fault::None));
            rig.ask_again().await;
            rig.until_in_force(SERIAL + 1).await;
            assert!(
                rig.cached("www.net."),
                "the install of B flushed the answer"
            );
            assert!(
                rig.snapshot_file().exists(),
                "the install of B deleted the file"
            );
            // An answer that B proved, under another TLD, which the flush of everything takes too.
            let com = rig.ask("www.com.", RecordType::A, AD).await;
            assert_eq!(com.rcode(), Rcode::NOERROR);
            assert!(rig.cached("www.com."));

            let (verdict, done) = match failing {
                true => (
                    tadoru_core::Validation::Bogus(tadoru_core::Fault::Signature),
                    resolver::Withdraw::Left,
                ),
                false => (tadoru_core::Validation::Secure, resolver::Withdraw::Kept),
            };
            assert_eq!(rig.fail(a, verdict), done, "{failing}");
            assert_eq!(rig.in_force(), Ok(SERIAL + 1), "B stays in force");
            if failing {
                assert!(
                    within(ACTED, || !rig.cached("www.net.")).await,
                    "the answer that A proved stays"
                );
                // The flush clears one shard at a time, so the answer of B waits on its own.
                assert!(
                    within(ACTED, || !rig.cached("www.com.")).await,
                    "the answer that B proved stays"
                );
                assert!(
                    within(ACTED, || !rig.snapshot_file().exists()).await,
                    "the snapshot stays"
                );
                assert_eq!(rig.withdrawn(), 1);
            } else {
                tokio::time::sleep(ACTED).await;
                assert!(rig.cached("www.net."), "the control flushed the answer");
                assert!(
                    rig.cached("www.com."),
                    "the control flushed the answer of B"
                );
                assert!(rig.snapshot_file().exists(), "the control deleted the file");
                assert_eq!(rig.withdrawn(), 0);
            }
        });
    }
}
