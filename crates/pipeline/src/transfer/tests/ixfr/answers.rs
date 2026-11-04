//! What an operator sees of an IXFR answer (`03-ixfr.md`, "What an operator sees", task 15a1): the
//! counter `dns_ixfr_answers_total` of the form that the decision chose, the counter of
//! `02-axfr.md`, and the gauges of the lists of the set in force.

use super::*;
use crate::tests::browsing::Tally;
use crate::transfer::{CutReason, Ended};

/// The series of `dns_ixfr_answers_total` with `transport`, `kind` and `reason`.
fn answered(tally: &Tally, transport: &str, kind: &str, reason: &str) -> u64 {
    tally.labelled(
        crate::telemetry::IXFR_ANSWERS,
        &[("transport", transport), ("kind", kind), ("reason", reason)],
    )
}

/// What `service` answers an IXFR from `serial` of `client` over UDP.
async fn udp_from(service: &DnsService, client: &str, serial: u32) -> Message<'static> {
    let mut out = Vec::new();
    service
        .handle(
            &wire(&ixfr(serial)),
            context(client, Transport::Udp),
            &mut out,
        )
        .await;
    Message::parse(&out)
        .expect("an answer that reads")
        .into_owned()
}

/// The serial that lies exactly 2^31 from `serial`, so neither is ahead.
const fn half_away(serial: u32) -> u32 {
    serial.wrapping_add(1 << 31)
}

/// No refusal and no failure counts in `dns_ixfr_answers_total`: a stranger over TCP and over UDP,
/// a stopped zone, and a client behind that finds every place taken. The control: the same client
/// at the serial of the full server gets the SOA, which takes no place, and counts once. Break:
/// count before the check of the client, of the state or of the places.
#[tokio::test]
async fn a_refusal_or_a_failure_counts_no_ixfr_answer() {
    let tally = Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let set = listed(&versions());
    let service = gated(&set, crate::Ixfr::Incremental);
    let refused = ask_from(&service, "198.51.100.7", 2).await;
    assert_eq!(coded(&refused), prohibited());
    let refused = udp_from(&service, "198.51.100.7", 2).await;
    assert_eq!(refused.rcode(), Rcode::REFUSED);
    let id = served(&set).id().clone();
    let stopped = Arc::new(set.with_stopped(&[(id, Arc::from("a test"))]));
    let stopped = gated(&stopped, crate::Ixfr::Incremental);
    assert_eq!(
        coded(&ask_from(&stopped, CLIENT, 2).await).0,
        Rcode::SERVFAIL
    );
    assert_eq!(udp_from(&stopped, CLIENT, 2).await.rcode(), Rcode::SERVFAIL);
    let full = crate::transfer::TransferLimits {
        transfers: 0,
        ..roomy()
    };
    let full = gated_under(&set, crate::Ixfr::Incremental, full);
    assert_eq!(coded(&ask_from(&full, CLIENT, 2).await).0, Rcode::SERVFAIL);
    assert_eq!(tally.total(crate::telemetry::IXFR_ANSWERS), 0);
    let current = ask_from(&full, CLIENT, 4).await;
    assert_eq!(single(&current).0.answers.len(), 1);
    assert_eq!(answered(&tally, "tcp", "ixfr-current", "none"), 1);
    assert_eq!(tally.total(crate::telemetry::IXFR_ANSWERS), 1);
}

/// Each form of an answer counts once by its transport, its kind and its reason: over TCP the
/// differences, the SOA at the serial and ahead of it, the whole zone with `not-held`,
/// `undefined`, `empty`, `whole-zone-time` and `budget`; over UDP the SOA at the serial and ahead
/// of it, the SOA alone behind and at 2^31, and TC inside the whole-zone time. A run that the
/// budget refuses counts as the whole zone and not as a run. Breaks: swap two reasons, or count a
/// run before its admission. Two clients ask the empty list, so a reason swapped with another
/// shows.
#[tokio::test]
async fn each_form_of_an_ixfr_answer_counts_once() {
    let tally = Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let versions = versions();
    let set = listed(&versions);
    let service = gated(&set, crate::Ixfr::Incremental);
    let run = transfer(ask_from(&service, CLIENT, 2).await);
    assert_eq!(run.kind(), TransferKind::IxfrIncremental);
    for serial in [4, 5] {
        assert_eq!(
            single(&ask_from(&service, CLIENT, serial).await)
                .0
                .answers
                .len(),
            1
        );
    }
    for (serial, reason) in [
        (1, WholeReason::NotHeld),
        (half_away(4), WholeReason::Undefined),
    ] {
        assert_eq!(
            transfer(ask_from(&service, CLIENT, serial).await).reason(),
            Some(reason)
        );
    }
    // Two clients at an empty list, so a reason swapped with that of one other row shows.
    let empty = gated(&listed(&versions[2..]), crate::Ixfr::Incremental);
    for serial in [2, 3] {
        assert_eq!(
            transfer(ask_from(&empty, CLIENT, serial).await).reason(),
            Some(WholeReason::Empty)
        );
    }
    let waiting = gated(
        &listed_from(Fresh::WholeZoneTime, &versions[1..2]),
        crate::Ixfr::Incremental,
    );
    assert_eq!(
        transfer(ask_from(&waiting, CLIENT, 3).await).reason(),
        Some(WholeReason::WholeZoneTime)
    );
    let (soa, run_of_2) = run_of(&set, 2);
    let room = served(&set).footprint() + run_footprint(&soa, &run_of_2);
    let tight = crate::transfer::TransferLimits {
        budget: room - 1,
        ..roomy()
    };
    let tight = gated_under(&set, crate::Ixfr::Incremental, tight);
    let held = transfer(ask(&tight, &axfr(), context(CLIENT, Transport::Tcp)).await);
    let budget = transfer(ask_from(&tight, CLIENT, 2).await);
    assert_eq!(budget.reason(), Some(WholeReason::Budget));
    drop((run, held, budget));

    for serial in [4, 5, 2, half_away(4)] {
        assert_eq!(udp_from(&service, CLIENT, serial).await.answers.len(), 1);
    }
    let tc = udp_from(&waiting, CLIENT, 3).await;
    assert!(tc.flags.truncated() && tc.answers.is_empty());

    let tcp = |kind, reason| answered(&tally, "tcp", kind, reason);
    let udp = |kind, reason| answered(&tally, "udp", kind, reason);
    assert_eq!(tcp("ixfr-incremental", "none"), 1);
    assert_eq!(tcp("ixfr-current", "none"), 2);
    for (reason, count) in [
        ("not-held", 1),
        ("undefined", 1),
        ("empty", 2),
        ("whole-zone-time", 1),
        ("budget", 1),
    ] {
        assert_eq!(tcp("ixfr-whole", reason), count, "{reason}");
    }
    assert_eq!(udp("ixfr-current", "none"), 2);
    assert_eq!(udp("ixfr-over-tcp", "none"), 2);
    assert_eq!(udp("ixfr-over-tcp", "whole-zone-time"), 1);
    assert_eq!(tally.total(crate::telemetry::IXFR_ANSWERS), 14);
}

/// `dns_transfers_total` keeps the kinds `axfr` and `ixfr` of `02-axfr.md` and what it counted:
/// an incremental transfer and a whole one each count as `ixfr` when they end, and the SOA answer
/// over TCP counts as `ixfr` and `sent` too. The answer over UDP counts nothing there. The control:
/// no series carries the kinds of the line. Break: the kind of the line in the old counter.
#[tokio::test]
async fn the_counter_of_transfers_keeps_its_kinds() {
    let tally = Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let service = gated(&listed(&versions()), crate::Ixfr::Incremental);
    transfer(ask_from(&service, CLIENT, 2).await).end(Ended::Sent);
    transfer(ask_from(&service, CLIENT, 1).await).end(Ended::Cut(CutReason::Drain));
    assert_eq!(
        single(&ask_from(&service, CLIENT, 4).await).0.answers.len(),
        1
    );
    assert_eq!(udp_from(&service, CLIENT, 2).await.answers.len(), 1);
    let of = |kind: &str, outcome: &str| {
        tally.labelled(
            crate::telemetry::TRANSFERS,
            &[("kind", kind), ("outcome", outcome)],
        )
    };
    assert_eq!((of("ixfr", "sent"), of("ixfr", "cut")), (2, 1));
    assert_eq!(tally.total(crate::telemetry::TRANSFERS), 3);
}

/// The gauges show the differences of the set that goes in force and their memory, by both paths
/// that put a set in force: the publish of an update (`reload_zones`) and a reload. A set with no
/// list sets both to 0. Break: set the gauges in one of the two paths alone.
#[tokio::test]
async fn the_gauges_follow_the_set_in_force_on_both_paths() {
    let tally = Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let gauges = || {
        (
            tally.gauge(crate::telemetry::ZONE_DIFFERENCES),
            tally.gauge(crate::telemetry::ZONE_DIFFERENCES_BYTES),
        )
    };
    let versions = versions();
    let listed = listed(&versions);
    let bare = set(vec![versions[2].clone()]);
    let expected = |set: &zone::Zones| {
        (
            Some(set.differences_count() as f64),
            Some(set.differences_heap_size() as f64),
        )
    };
    assert_eq!(listed.differences_count(), 2);
    let service = gated(&bare, crate::Ixfr::Incremental);
    service.reload_zones(Arc::clone(&listed), None);
    assert_eq!(gauges(), expected(&listed));
    service.reload_zones(Arc::clone(&bare), None);
    assert_eq!(gauges(), expected(&bare));
    let settings = crate::Settings {
        zones: Arc::clone(&listed),
        ..service.settings()
    };
    service.reload(7, settings);
    assert_eq!(gauges(), expected(&listed));
    let settings = crate::Settings {
        zones: Arc::clone(&bare),
        ..service.settings()
    };
    service.reload(8, settings);
    assert_eq!(gauges(), expected(&bare));
}
