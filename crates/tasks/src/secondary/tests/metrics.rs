//! The metrics of the refresh task: each try that ended by its outcome, each transfer in by its
//! kind and how it ended, the octets of its messages, and the secondary zones by their state.
//! Each test counts in a recorder of its own, on the thread of the test, which runs the task and
//! its tries.

use std::net::{IpAddr, Ipv6Addr};

use config::Payload;
use dns_proto::Rcode;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

use super::primary::{GATE, Ixfr};
use super::*;

/// The address that `www` takes where a test gives the same serial other records.
const OTHER: u32 = 99;

/// The states of the gauge: the states of the report, then `off`.
const STATES: [&str; 7] = [
    "unloaded", "fresh", "due", "retrying", "expired", "pending", "off",
];

/// A recorder of the metrics, the default of the thread of the test while it lives.
pub(super) struct Meters {
    handle: PrometheusHandle,
    _local: ::metrics::LocalRecorderGuard<'static>,
}

impl Meters {
    pub(super) fn new() -> Self {
        // The recorder lives to the end of the test run, so the guard can borrow it.
        let recorder: &'static _ = Box::leak(Box::new(PrometheusBuilder::new().build_recorder()));
        Self {
            handle: recorder.handle(),
            _local: ::metrics::set_default_local_recorder(recorder),
        }
    }

    /// The value of `series`, its name and labels as the exporter writes them, or 0 where the
    /// exporter shows none.
    pub(super) fn value(&self, series: &str) -> u64 {
        let text = self.handle.render();
        text.lines()
            .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
            .map_or(0, |value| value.trim().parse::<f64>().unwrap() as u64)
    }

    pub(super) fn tries(&self, outcome: &str) -> u64 {
        self.value(&format!(
            "dns_secondary_tries_total{{outcome=\"{outcome}\"}}"
        ))
    }

    /// The transfers of `kind` and `outcome` over plain DNS.
    fn transfers(&self, kind: &str, outcome: &str) -> u64 {
        self.over("tcp", kind, outcome)
    }

    /// The transfers of `kind` and `outcome` over `transport`, whatever the order of the labels.
    pub(super) fn over(&self, transport: &str, kind: &str, outcome: &str) -> u64 {
        let wanted = [
            format!("kind=\"{kind}\""),
            format!("transport=\"{transport}\""),
            format!("outcome=\"{outcome}\""),
        ];
        self.every_transfer()
            .iter()
            .filter(|line| wanted.iter().all(|label| line.contains(label)))
            .filter_map(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
            .sum()
    }

    /// Every series of the transfers, as the exporter writes them.
    pub(super) fn every_transfer(&self) -> Vec<String> {
        self.handle
            .render()
            .lines()
            .filter(|line| line.starts_with("dns_secondary_transfers_total{"))
            .map(String::from)
            .collect()
    }

    fn octets(&self) -> u64 {
        self.value("dns_secondary_transfer_octets_total")
    }

    /// The gauge of each state, in the order of [`STATES`].
    fn states(&self) -> [u64; 7] {
        STATES.map(|state| self.value(&format!("dns_secondary_zones{{state=\"{state}\"}}")))
    }

    /// Whether every state shows in the gauge, and only `state` with 1.
    fn only(&self, state: &str) -> bool {
        let text = self.handle.render();
        STATES.iter().all(|each| {
            let want = u64::from(*each == state);
            let series = format!("dns_secondary_zones{{state=\"{each}\"}} ");
            text.lines().any(|line| line.starts_with(&series)) && self.states_of(each) == want
        })
    }

    fn states_of(&self, state: &str) -> u64 {
        self.value(&format!("dns_secondary_zones{{state=\"{state}\"}}"))
    }

    /// Whether every state shows in the gauge with 0.
    fn all_zero(&self) -> bool {
        let text = self.handle.render();
        STATES.iter().all(|each| {
            let series = format!("dns_secondary_zones{{state=\"{each}\"}} 0");
            text.lines().any(|line| line == series)
        })
    }
}

impl Running {
    /// Send an ask for `apex` as the route sends it, and wait for its answer.
    async fn asked(&self, apex: &str, full: bool) -> zone::RefreshAsked {
        let (answer, answered) = tokio::sync::oneshot::channel();
        let reply = Box::new(move |asked: zone::RefreshAsked| answer.send(asked).is_ok());
        self.asks
            .try_send(zone::RefreshAsk {
                zone: zone_id(apex),
                full,
                root: None,
                apex: None,
                reply,
            })
            .expect("the queue of asks takes the ask");
        tokio::time::timeout(Duration::from_secs(5), answered)
            .await
            .expect("the task answers within the wait")
            .expect("the task replies")
    }

    /// A full ask of `apex` past the floor of the last try, and the end of the try that it starts,
    /// the try `count`.
    async fn full_try(&self, apex: &str, count: usize) {
        tokio::time::sleep(zone::REFRESH_FLOOR + Duration::from_secs(1)).await;
        let asked = self.asked(apex, true).await;
        assert!(
            matches!(asked, zone::RefreshAsked::Started { .. }),
            "{asked:?}"
        );
        self.tries_end(count, Duration::from_secs(120)).await;
    }

    /// Replace the `zone.toml` of `apex` with one that copies from `primary`, with `more`.
    fn replaced(&self, name: &str, apex: &str, primary: SocketAddr, more: &str) {
        self.revise(
            name,
            Payload::ReplaceFile {
                path: meta_path(apex),
                content: meta(apex, &[primary], more),
            },
        );
    }

    /// Wait for the gauge of the states to be `want`.
    async fn gauged(&self, meters: &Meters, what: &str, want: impl Fn(&Meters) -> bool) {
        self.until(what, Duration::from_secs(30), |_| want(meters))
            .await;
    }
}

/// A secondary of `copy.test` from one primary that serves `served`, with its first try ended.
/// The test makes its [`Meters`] first, so the task counts in them from its start.
async fn first(served: Served) -> (Primary, Running) {
    let primary = Primary::new(&[("copy.test", served)]).await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    (primary, running)
}

/// An AXFR that loads counts one try `loaded`, one transfer `axfr` and `ok`, the octets of the
/// message that the primary sent, and the zone `fresh` with every other state at 0. Breaks: no
/// count of the try, the octets with the length of two octets, no zeros for the other states.
#[tokio::test(start_paused = true)]
async fn an_axfr_that_loads_counts_its_try_its_transfer_and_its_octets() {
    let meters = Meters::new();
    let (primary, running) = first(Served::at(10)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    assert_eq!(meters.tries("loaded"), 1);
    assert_eq!(meters.tries("failed"), 0);
    assert_eq!(meters.transfers("axfr", "ok"), 1);
    assert_eq!(
        meters.every_transfer().len(),
        1,
        "{:?}",
        meters.every_transfer()
    );
    let sent = u64::try_from(primary.sent.load(Ordering::SeqCst)).unwrap();
    assert!(sent > 0);
    assert_eq!(meters.octets(), sent);
    running
        .gauged(&meters, "the zone fresh", |meters| meters.only("fresh"))
        .await;
}

/// A check at the serial of the copy counts one try `current`, and no transfer. Break: a check
/// counted as a transfer.
#[tokio::test(start_paused = true)]
async fn a_check_counts_a_try_and_no_transfer() {
    let meters = Meters::new();
    let (_primary, running) = first(Served::at(10)).await;
    running.tries_end(2, Duration::from_secs(4000)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Current);
    assert_eq!(meters.tries("current"), 1);
    assert_eq!(meters.tries("loaded"), 1);
    assert_eq!(
        meters.every_transfer().len(),
        1,
        "{:?}",
        meters.every_transfer()
    );
    assert_eq!(meters.transfers("axfr", "ok"), 1);
}

/// An IXFR that the primary answers REFUSED counts `ixfr` and `refused`, and the AXFR after it
/// counts on its own, `axfr` and `ok`. Breaks: no count of the IXFR before its AXFR, and `refused`
/// and `stream` swapped.
#[tokio::test(start_paused = true)]
async fn a_refused_ixfr_and_its_axfr_count_as_two_transfers() {
    let meters = Meters::new();
    let (primary, running) = first(Served::at(10)).await;
    primary.set("copy.test", |served| {
        served.serial = 11;
        served.ixfr_code = Some(Rcode::REFUSED);
    });
    running.tries_end(2, Duration::from_secs(4000)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    assert_eq!(meters.transfers("ixfr", "refused"), 1);
    assert_eq!(meters.transfers("axfr", "ok"), 2);
    assert_eq!(
        meters.every_transfer().len(),
        2,
        "{:?}",
        meters.every_transfer()
    );
    assert_eq!(meters.tries("loaded"), 2);
}

/// A whole zone with a record outside the zone counts `axfr` and `stream`, the try `failed`, and
/// the zone `unloaded`. Break: `refused` and `stream` swapped.
#[tokio::test(start_paused = true)]
async fn a_stream_that_the_reader_refuses_counts_stream() {
    let meters = Meters::new();
    let served = Served {
        outside: true,
        ..Served::at(10)
    };
    let (primary, running) = first(served).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    assert_eq!(meters.transfers("axfr", "stream"), 1);
    assert_eq!(
        meters.every_transfer().len(),
        1,
        "{:?}",
        meters.every_transfer()
    );
    assert_eq!(meters.tries("failed"), 1);
    // The octets of the stream that the reader refused count too.
    let sent = u64::try_from(primary.sent.load(Ordering::SeqCst)).unwrap();
    assert_eq!(meters.octets(), sent);
    running
        .gauged(&meters, "the zone unloaded", |meters| {
            meters.only("unloaded")
        })
        .await;
}

/// A whole zone behind the copy, by a full ask, counts `witness`, and so does the same serial with
/// other records, which the serial witness refuses. Break: the witness counted as `local`.
#[tokio::test(start_paused = true)]
async fn a_copy_that_the_witness_refuses_counts_witness() {
    let meters = Meters::new();
    let (primary, running) = first(Served::at(10)).await;
    primary.set("copy.test", |served| served.serial = 9);
    running.full_try("copy.test", 2).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    assert_eq!(meters.transfers("axfr", "witness"), 1);

    primary.set("copy.test", |served| {
        served.serial = 10;
        served.www = Some(OTHER);
    });
    running.full_try("copy.test", 3).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(detail.contains("kept serial 10"), "{detail}");
    assert_eq!(meters.transfers("axfr", "witness"), 2);
    assert_eq!(meters.tries("failed"), 2);
}

/// Differences that do not apply to the copy count `ixfr` and `build`, and the AXFR after them
/// `ok`. Break: a fault of the apply counted as `stream`.
#[tokio::test(start_paused = true)]
async fn differences_that_do_not_apply_count_build() {
    let meters = Meters::new();
    let (primary, running) = first(Served::at(10)).await;
    primary.set("copy.test", |served| {
        served.serial = 11;
        served.ixfr = Ixfr::Deleting(OTHER);
    });
    running.tries_end(2, Duration::from_secs(4000)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    assert_eq!(meters.transfers("ixfr", "build"), 1);
    assert_eq!(meters.transfers("axfr", "ok"), 2);
}

/// A full ask goes to AXFR with no check, and a primary that takes the connection and sends
/// nothing past the wait of a message counts `axfr` and `timeout`. Break: a pause counted as
/// `stream`.
#[tokio::test(start_paused = true)]
async fn a_primary_that_sends_nothing_counts_timeout() {
    let meters = Meters::new();
    let (primary, running) = first(Served::at(10)).await;
    let _gate = Arc::clone(&primary.gate)
        .acquire_many_owned(GATE)
        .await
        .unwrap();
    running.full_try("copy.test", 2).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(detail.contains("sent no message"), "{detail}");
    assert_eq!(meters.transfers("axfr", "timeout"), 1);
    assert_eq!(meters.transfers("axfr", "ok"), 1);
}

/// A try that panics counts `failed`, and no transfer. Break: a try that panicked counted as
/// anything else, or not at all.
#[tokio::test(start_paused = true)]
async fn a_try_that_panics_counts_failed() {
    let meters = Meters::new();
    let primary = Primary::new(&[("copy.test", Served::at(10))]).await;
    let running = started_with(
        &[("copy.test", meta("copy.test", &[primary.address], ""))],
        |hooks, _| hooks.panic_next.store(true, Ordering::SeqCst),
    );
    running.tries_end(1, Duration::from_secs(5)).await;
    assert_eq!(
        running.last("copy.test").2,
        "the try stopped without an answer"
    );
    assert_eq!(meters.tries("failed"), 1);
    assert_eq!(meters.tries("loaded"), 0);
    assert!(meters.every_transfer().is_empty());
}

/// The gauge follows the revisions: a zone turned off counts `off` and not `pending`, a zone that
/// a revision removes counts in no state, and the stop of the task sets every state to 0. Breaks:
/// an off zone counted as `pending`, no zeros for a state that empties, and no zeros at the stop.
#[tokio::test(start_paused = true)]
async fn the_gauge_follows_the_revisions_and_the_stop() {
    let meters = Meters::new();
    let (primary, running) = first(Served::at(10)).await;
    running
        .gauged(&meters, "the zone fresh", |meters| meters.only("fresh"))
        .await;
    running.replaced("off", "copy.test", primary.address, "enabled = false\n");
    running
        .gauged(&meters, "the zone off", |meters| meters.only("off"))
        .await;
    running.replaced("on", "copy.test", primary.address, "");
    running
        .gauged(&meters, "the zone on again", |meters| {
            meters.states_of("off") == 0 && meters.states().iter().sum::<u64>() == 1
        })
        .await;
    running.revise(
        "gone",
        Payload::DeleteFile {
            path: meta_path("copy.test"),
        },
    );
    running
        .gauged(&meters, "no secondary", Meters::all_zero)
        .await;
    running.revise(
        "back",
        Payload::CreateFile {
            path: meta_path("copy.test"),
            content: meta("copy.test", &[primary.address], ""),
        },
    );
    running
        .gauged(&meters, "the zone back", |meters| {
            meters.states().iter().sum::<u64>() == 1
        })
        .await;
    running.shared.stop.close();
    running.gauged(&meters, "the stop", Meters::all_zero).await;
}

/// A try of a zone that a revision turns off while its transfer runs is refused at the lock, which
/// counts `local`, and the try still counts `failed`, although the task no longer follows the zone.
/// Breaks: the try counted after the filter of the incarnation, and a refusal of the applier
/// counted as `witness`.
#[tokio::test(start_paused = true)]
async fn a_load_that_the_lock_refuses_counts_local_and_its_try() {
    let meters = Meters::new();
    let primary = Primary::new(&[("copy.test", Served::at(10))]).await;
    let gate = Arc::clone(&primary.gate)
        .acquire_many_owned(GATE)
        .await
        .unwrap();
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running
        .until("the first transfer", Duration::from_secs(10), |_| {
            primary.open.load(Ordering::SeqCst) == 1
        })
        .await;
    running.replaced("off", "copy.test", primary.address, "enabled = false\n");
    running
        .until(
            "the task lets the zone go",
            Duration::from_secs(10),
            |running| running.state("copy.test") == CopyState::Pending,
        )
        .await;
    drop(gate);
    running
        .until("the end of the try", Duration::from_secs(30), |_| {
            meters.tries("failed") == 1
        })
        .await;
    assert_eq!(meters.transfers("axfr", "local"), 1);
    assert_eq!(
        meters.every_transfer().len(),
        1,
        "{:?}",
        meters.every_transfer()
    );
    assert_eq!(running.ended(), 1);
}

/// A load that waits before the lock past the time of its try is refused late, which counts
/// `timeout`. Break: a late load counted as `local`.
#[tokio::test(start_paused = true)]
// The test holds the lock of the hook across its waits on purpose: the load waits on it on its
// blocking thread, not on this one.
#[allow(clippy::await_holding_lock)]
async fn a_load_past_the_time_of_its_try_counts_timeout() {
    let meters = Meters::new();
    let primary = Primary::new(&[("copy.test", Served::at(10))]).await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    let held = running.shared.hooks.before_load.lock().unwrap();
    until_stopped("the load after its temporary file", || {
        running.shared.hooks.loads.load(Ordering::SeqCst) == 1
    })
    .await;
    tokio::time::advance(TRY_LIMIT + Duration::from_secs(1)).await;
    drop(held);
    until_stopped("the end of the try", || running.ended() == 1).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    assert_eq!(meters.transfers("axfr", "timeout"), 1);
    assert_eq!(
        meters.every_transfer().len(),
        1,
        "{:?}",
        meters.every_transfer()
    );
    assert_eq!(meters.tries("failed"), 1);
}

/// The revisions go: the manager and `Live` drop, the task ends, and every state reads 0. Break:
/// no zeros when the task ends at the end of the revisions.
#[tokio::test(start_paused = true)]
async fn the_gauge_reads_zero_once_the_revisions_go() {
    let meters = Meters::new();
    let (_primary, running) = first(Served::at(10)).await;
    running
        .gauged(&meters, "the zone fresh", |meters| meters.only("fresh"))
        .await;
    let Running { manager, live, .. } = running;
    drop(manager);
    drop(live);
    until_stopped("the end of the task", || meters.all_zero()).await;
}

/// A panic of the loop of the task sets every state to 0, as each other end of the task does.
/// Without the panic, the revision that turns the zone off would read `off`. Break: the zeros set
/// after the shutdown of the jobs, which a panic of the loop never reaches.
#[tokio::test(start_paused = true)]
async fn the_gauge_reads_zero_once_the_loop_panics() {
    let meters = Meters::new();
    let (primary, running) = first(Served::at(10)).await;
    running
        .gauged(&meters, "the zone fresh", |meters| meters.only("fresh"))
        .await;
    let next = running.shared.hooks.turns.load(Ordering::SeqCst) + 1;
    running
        .shared
        .hooks
        .panic_turn
        .store(next, Ordering::SeqCst);
    running.replaced("off", "copy.test", primary.address, "enabled = false\n");
    running
        .gauged(&meters, "the panic of the loop", Meters::all_zero)
        .await;
    assert!(running.shared.hooks.turns.load(Ordering::SeqCst) >= next);
}

/// A source of no address of the family of the primary fails the transfer of a full ask on this
/// side, which counts `local`. The check before it fails the same way and counts no transfer.
/// Break: a fault of a socket of this side counted as `stream`.
#[tokio::test(start_paused = true)]
async fn a_source_of_another_family_counts_local() {
    let meters = Meters::new();
    let primary = Primary::new(&[("copy.test", Served::at(10))]).await;
    let running = started_with(
        &[("copy.test", meta("copy.test", &[primary.address], ""))],
        |hooks, _| *hooks.sources.lock().unwrap() = vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
    );
    // The first try and its retry after `min_retry`. The wait of the next retry doubles, so the
    // full ask after the floor comes before it.
    running.tries_end(2, Duration::from_secs(120)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    assert!(meters.every_transfer().is_empty());
    running.full_try("copy.test", 3).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(detail.contains("outbound_addresses"), "{detail}");
    assert_eq!(meters.transfers("axfr", "local"), 1);
    assert_eq!(
        meters.every_transfer().len(),
        1,
        "{:?}",
        meters.every_transfer()
    );
    assert_eq!(meters.tries("failed"), 3);
}

/// A TSIG fault of a transfer counts `stream`, a TSIG error of the primary too: that error is a
/// claim of the peer that no signature covers, and `refused` is a code of an answer that the
/// required check passed. Break: a TSIG error of the primary counts `refused`.
#[test]
fn a_tsig_fault_of_a_transfer_counts_stream() {
    use tadoru_core::tsig::ReplyFault;
    let primary = "192.0.2.1:53".parse().unwrap();
    for fault in [
        ReplyFault::Unsigned,
        ReplyFault::Mac,
        ReplyFault::Refused {
            error: dns_proto::tsig::TsigError::BADKEY,
            server_time: None,
        },
    ] {
        let failed = resolver::TransferFailed::Tsig { primary, fault };
        assert_eq!(
            crate::secondary::attempt::failure_class(&failed),
            crate::secondary::meters::Ended::Stream,
            "{failed}"
        );
    }
}
