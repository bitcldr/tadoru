//! The counts of the walk on the local copy of the root: each reply that it took from the copy,
//! each question of the root zone that went to the root servers with its reason, and each copy
//! that it withdrew. Each test counts in a recorder of its own, the default of its thread, which
//! runs the walk.

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

use super::*;
use crate::local_root::Revised;

/// A recorder of the metrics, the default of the thread of the test while it lives.
struct Meters {
    handle: PrometheusHandle,
    _local: metrics::LocalRecorderGuard<'static>,
}

impl Meters {
    fn new() -> Self {
        // The recorder lives to the end of the test run, so the guard can borrow it.
        let recorder: &'static _ = Box::leak(Box::new(PrometheusBuilder::new().build_recorder()));
        Self {
            handle: recorder.handle(),
            _local: metrics::set_default_local_recorder(recorder),
        }
    }

    /// The value of `series`, its name and labels as the exporter writes them, or 0 where the
    /// exporter shows none.
    fn value(&self, series: &str) -> u64 {
        let text = self.handle.render();
        text.lines()
            .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
            .map_or(0, |value| value.trim().parse::<f64>().unwrap() as u64)
    }

    fn answers(&self) -> u64 {
        self.value("dns_local_root_answers_total")
    }

    fn fallbacks(&self, reason: &str) -> u64 {
        self.value(&format!(
            "dns_local_root_fallbacks_total{{reason=\"{reason}\"}}"
        ))
    }

    /// Every series of the fallbacks, as the exporter writes them.
    fn every_fallback(&self) -> Vec<String> {
        self.handle
            .render()
            .lines()
            .filter(|line| line.starts_with("dns_local_root_fallbacks_total{"))
            .map(String::from)
            .collect()
    }

    fn withdrawals(&self) -> u64 {
        self.value("dns_local_root_withdrawals_total")
    }

    /// Every series of the queries below the root, as the exporter writes them, in the order of
    /// their text.
    fn every_below_root(&self) -> Vec<String> {
        self.handle
            .render()
            .lines()
            .filter(|line| line.starts_with("dns_below_root_queries_total{"))
            .map(String::from)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// The sum of the queries below the root over every purpose.
    fn below_root(&self) -> u64 {
        self.every_below_root()
            .iter()
            .map(|line| line.rsplit(' ').next().unwrap().parse::<f64>().unwrap() as u64)
            .sum()
    }
}

/// Each reply that the walk takes from the copy counts once, and no question falls back: a walk
/// that the copy answers alone moves the count, and so does each later one. Break: no count of a
/// reply of the copy.
#[tokio::test]
async fn each_reply_of_the_copy_counts_an_answer() {
    let meters = Meters::new();
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    walk(&namespace, "www.com", RecordType::A).await.unwrap();
    let first = meters.answers();
    // The referral to `com`, and the chain questions of the keys of `.` and the DS set of `com`.
    assert!(first >= 2, "{first}");
    let walked = walk(&namespace, "no-such-tld", RecordType::A)
        .await
        .unwrap();
    assert_eq!(walked.reply.rcode(), Rcode::NXDOMAIN);
    assert_eq!(meters.answers(), first + 1);
    assert_eq!(scratch.root.queries(), 0);
    assert_eq!(meters.every_fallback(), Vec::<String>::new());
}

/// A question of the root zone that goes to the root servers while the walk holds the slot counts
/// with the reason of the slot: `unloaded` with no copy, `expired` past the deadline, `no-anchor`
/// with anchors that hold no key, and `clock` with a clock inside its grace window. Each case
/// counts its own reason alone. Break: every reason counted as `unloaded`.
#[tokio::test]
async fn a_question_that_goes_to_the_root_servers_counts_its_reason() {
    use crate::anchors::TrustAnchors;
    let scratch = Scratch::new().await;
    let anchor = scratch.root_zone.anchor();
    let unconfirmed = tadoru_core::ClockGate::new(
        std::time::UNIX_EPOCH,
        std::time::Instant::now(),
        Duration::from_secs(3_600),
    );
    let (expired, deadline) = scratch.slot(true);
    deadline.0.store(true, Ordering::SeqCst);
    let (in_force, _) = scratch.slot(true);
    let cases: [(&str, Arc<LocalRoot>, Arc<Validator>); 4] = [
        ("unloaded", LocalRoot::new(), validator(anchor.clone())),
        ("expired", expired, validator(anchor.clone())),
        (
            "no-anchor",
            Arc::clone(&in_force),
            validator(TrustAnchors::keys(Vec::new())),
        ),
        ("clock", in_force, validating(anchor, unconfirmed)),
    ];
    for (reason, slot, validator) in cases {
        let meters = Meters::new();
        let before = scratch.root.queries();
        let namespace = scratch.primed(&slot, Some(validator));
        // A failure of validation is the case's to give. What counts is who was asked.
        let _ = walk(&namespace, &format!("{reason}-tld"), RecordType::A).await;
        assert!(scratch.root.queries() > before, "{reason}");
        assert!(meters.fallbacks(reason) >= 1, "{reason}");
        let others: Vec<String> = meters
            .every_fallback()
            .into_iter()
            .filter(|series| !series.contains(&format!("\"{reason}\"")))
            .collect();
        assert_eq!(others, Vec::<String>::new(), "{reason}");
        assert_eq!(meters.answers(), 0, "{reason}");
    }
}

/// A zone that is off, and a walk with no validator, which is idle as `not-validating`, send
/// their questions to the root servers and count no fallback. A walk with no validator counts
/// none also where the copy expired, which the slot reads first. Breaks: the reasons of the use of
/// the revision counted too. The reason of the slot counted for a walk with no validator.
#[tokio::test]
async fn an_off_or_idle_slot_counts_no_fallback() {
    let scratch = Scratch::new().await;
    let off = LocalRoot::new();
    off.withdraw_for(CopyGeneration::new(2), Revised::Off);
    let (in_force, _) = scratch.slot(true);
    let (expired, deadline) = scratch.slot(true);
    deadline.0.store(true, Ordering::SeqCst);
    for (case, slot, validator) in [
        ("off", off, Some(validator(scratch.root_zone.anchor()))),
        ("no validator", in_force, None),
        ("no validator, expired", expired, None),
    ] {
        let meters = Meters::new();
        let before = scratch.root.queries();
        let namespace = scratch.primed(&slot, validator);
        let _ = walk(&namespace, "idle-tld", RecordType::A).await;
        assert!(scratch.root.queries() > before, "{case}");
        assert_eq!(meters.every_fallback(), Vec::<String>::new(), "{case}");
    }
}

/// A reply of the copy that says nothing counts `useless`, and the root servers get the question.
/// Break: no count of a useless reply.
#[tokio::test]
async fn a_useless_reply_of_the_copy_counts_useless() {
    let meters = Meters::new();
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let _ = walk(&namespace, "no-such-tld", RecordType::IXFR).await;
    assert!(
        meters.fallbacks("useless") >= 1,
        "{:?}",
        meters.every_fallback()
    );
    assert!(scratch.root.queries() > 0);
}

/// A DS set that fails from the copy withdraws it, and counts one withdrawal. The next walk counts
/// `withdrawn` for its question of the root zone, and no second withdrawal. Break: no count of a
/// withdraw.
#[tokio::test]
async fn a_withdraw_counts_once_and_later_questions_count_withdrawn() {
    let meters = Meters::new();
    let scratch = Scratch::new().await;
    let slot = scratch.broken_slot();
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(meters.withdrawals(), 1);
    let before = meters.fallbacks("withdrawn");
    let _ = walk(&namespace, "after-tld", RecordType::A).await;
    assert!(meters.fallbacks("withdrawn") > before);
    assert_eq!(meters.withdrawals(), 1);
}

/// The first failure of copy A, which copy B replaced, answers `Left`, moves the watch of the slot,
/// and counts no withdrawal: the walk withdrew no copy in force. Break: the count of a withdrawal
/// moved into the arm of `Left`, or after the match.
#[tokio::test]
async fn a_failure_of_a_copy_that_left_force_counts_no_withdrawal() {
    use crate::iterate::Withdraw;
    let meters = Meters::new();
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let first = namespace.iteration.copy_in_force().unwrap();
    let expiry = Arc::new(Deadline::default()) as Arc<dyn CopyExpiry>;
    slot.install(
        scratch.index(true),
        expiry,
        CopyGeneration::new(2),
        Origin::Load,
    )
    .unwrap();
    let mut withdraws = slot.withdraws();
    let bogus = Validation::Bogus(tadoru_core::Fault::Signature);
    let done = namespace.iteration.withdraw_copy(&ds_failure(first), bogus);
    assert_eq!(done, Withdraw::Left);
    assert!(withdraws.has_changed().unwrap(), "the watch moved");
    let _ = withdraws.borrow_and_update();
    assert_eq!(meters.withdrawals(), 0);
}

/// The probe of a negative trust anchor at a TLD, with the copy in force: the walk of the probe
/// takes its replies from the copy, as a walk of the same name does, and the probe of the copy
/// takes one more. Two walks come first, so the chain store holds the keys of the root, and the
/// second counts what the walk of the probe counts. Break: no count of the reply of the probe of
/// the copy.
#[tokio::test]
async fn the_probe_of_the_copy_counts_its_reply() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    walk(&namespace, "probed-tld", RecordType::SOA)
        .await
        .unwrap();
    let meters = Meters::new();
    walk(&namespace, "probed-tld", RecordType::SOA)
        .await
        .unwrap();
    let walked = meters.answers();
    assert!(walked >= 1, "{walked}");
    let meters = Meters::new();
    let states = namespace
        .iteration
        .probe(&name("probed-tld"), Instant::now() + Duration::from_secs(3))
        .await;
    assert_eq!(states, [Some(Validation::Secure), Some(Validation::Secure)]);
    assert_eq!(meters.answers(), walked + 1);
    assert_eq!(meters.every_fallback(), Vec::<String>::new());
}

/// The same probe with no copy in the slot: the walk of the probe falls back as a walk of the
/// same name does, and the probe of the copy falls back once more, to the servers of the store.
/// Break: the probe reads the copy with no count.
#[tokio::test]
async fn the_probe_with_no_copy_counts_its_fallback() {
    let scratch = Scratch::new().await;
    let slot = LocalRoot::new();
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let _ = walk(&namespace, "probed-tld", RecordType::SOA).await;
    let meters = Meters::new();
    let _ = walk(&namespace, "probed-tld", RecordType::SOA).await;
    let walked = meters.fallbacks("unloaded");
    assert!(walked >= 1, "{walked}");
    let meters = Meters::new();
    let _ = namespace
        .iteration
        .probe(&name("probed-tld"), Instant::now() + Duration::from_secs(3))
        .await;
    assert_eq!(meters.fallbacks("unloaded"), walked + 1);
    assert_eq!(meters.answers(), 0);
}

/// A root server whose NXDOMAIN lacks the signature of its NSEC: the walk asks the question again,
/// past that server, and with no copy each first ask counts `unloaded` once. The ask again passes
/// over the copy too, so it counts nothing. Break: the slot read before the test of a server
/// passed over.
#[tokio::test]
async fn a_question_asked_again_counts_no_second_fallback() {
    let scratch = Scratch::new().await;
    let heard = Questions::default();
    let lacking = root_server(scratch.index(false), Arc::clone(&heard)).await;
    let slot = LocalRoot::new();
    let mut namespace = Namespace::new(
        &[(ip(1), &lacking), (ip(2), &scratch.com)],
        Limits::default(),
    );
    namespace.iteration = with(
        namespace.iteration,
        &slot,
        Some(validator(scratch.root_zone.anchor())),
    );
    let meters = Meters::new();
    let _ = walk(&namespace, "edu", RecordType::A).await;
    // The root server hears `edu` and the keys of `.`, once each: the ask again finds no other
    // server. Each question that it heard counts once, and the ask again counts nothing.
    let asked: Vec<_> = heard.lock().unwrap().clone();
    assert_eq!(
        asked,
        [
            ("edu".to_owned(), RecordType::A),
            (String::new(), RecordType::DNSKEY)
        ]
    );
    assert_eq!(
        meters.fallbacks("unloaded"),
        2,
        "{:?}",
        meters.every_fallback()
    );
}

/// With the copy in force, a walk of `www.com` counts the queries that the server of `com` heard,
/// and no more: the question as `answer` and the keys of `com` as `chain`, one each, with no
/// lookup. The referral, the keys of the root and the DS set of `com` come from the copy, which
/// counts nothing here. Then a TLD that does not exist gets NXDOMAIN from the copy with no query at
/// all: no series moves, and neither server hears anything. Breaks: no count in `record_as`.
/// Count a reply of the copy. Every query counted as `answer`.
#[tokio::test]
async fn a_walk_on_the_copy_counts_only_the_queries_below_the_root() {
    let meters = Meters::new();
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(scratch.root.queries(), 0);
    assert_eq!(scratch.com.queries(), 2, "the question and the keys of com");
    assert_eq!(
        meters.every_below_root(),
        [
            "dns_below_root_queries_total{purpose=\"answer\"} 1",
            "dns_below_root_queries_total{purpose=\"chain\"} 1",
        ]
    );
    let heard = scratch.com.queries();
    let walked = walk(&namespace, "no-such-tld", RecordType::A)
        .await
        .unwrap();
    assert_eq!(walked.reply.rcode(), Rcode::NXDOMAIN);
    assert_eq!(meters.below_root(), 2);
    assert_eq!(scratch.root.queries(), 0);
    assert_eq!(scratch.com.queries(), heard);
}

/// With no copy, the walk of `www.com` asks the root servers and the server of `com`, and only the
/// queries that the server of `com` heard count. Break: count the queries to the root servers too.
#[tokio::test]
async fn the_queries_to_the_root_servers_count_nothing_below_the_root() {
    let meters = Meters::new();
    let scratch = Scratch::new().await;
    let slot = LocalRoot::new();
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert!(scratch.root.queries() > 0);
    assert!(scratch.com.queries() > 0);
    assert_eq!(meters.below_root(), scratch.com.queries() as u64);
}

/// The probe of a negative trust anchor at `com`, with the copy in force: the walk of the probe
/// and the query of the probe to each server of `com` count, as many as the server heard. Break:
/// no step and no count in `probe_step`.
#[tokio::test]
async fn the_probe_of_a_tld_counts_its_queries_below_the_root() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let meters = Meters::new();
    let states = namespace
        .iteration
        .probe(&name("com"), Instant::now() + Duration::from_secs(3))
        .await;
    assert_eq!(states, [Some(Validation::Secure), Some(Validation::Secure)]);
    let heard = scratch.com.queries() as u64;
    assert!(heard >= 2, "the walk and the probe of com");
    assert_eq!(meters.below_root(), heard);
    assert_eq!(scratch.root.queries(), 0);
}
