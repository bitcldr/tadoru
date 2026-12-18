//! What an operator sees of an IXFR answer: the counter `dns_ixfr_answers_total` of the form that
//! the decision chose, the counter of an AXFR, the fields of the line `sent a zone transfer`, the
//! debug line of an answer of one SOA, and the gauges of the lists of the set in force.

use super::*;
use crate::tests::browsing::Tally;
use crate::tests::expired::{Stop, stopped_as};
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
/// a stopped zone, the zone as a copy past its deadline with no stop, and a client behind that
/// finds every place taken. The control: the same client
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
    for how in Stop::BOTH {
        let (stopped, _cells) = stopped_as(&set, &[(id.clone(), Arc::from("a test"))], how);
        let stopped = gated(&Arc::new(stopped), crate::Ixfr::Incremental);
        assert_eq!(
            coded(&ask_from(&stopped, CLIENT, 2).await).0,
            Rcode::SERVFAIL,
            "{how:?}"
        );
        assert_eq!(
            udp_from(&stopped, CLIENT, 2).await.rcode(),
            Rcode::SERVFAIL,
            "{how:?}"
        );
    }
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

/// `dns_transfers_total` keeps the kinds `axfr` and `ixfr` and what it counted: an incremental
/// transfer and a whole one each count as `ixfr` when they end, and the SOA answer over TCP counts
/// as `ixfr` and `sent` too. The answer over UDP counts nothing there. The control: no series
/// carries the kinds of the line. Break: the kind of the line in the old counter.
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
            &[("kind", kind), ("outcome", outcome), ("transport", "tcp")],
        )
    };
    assert_eq!((of("ixfr", "sent"), of("ixfr", "cut")), (2, 1));
    assert_eq!(tally.total(crate::telemetry::TRANSFERS), 3);
}

/// What `run` logs at the level of debug and above, with no colours. The future runs on this
/// thread alone, as a test of one thread runs it.
pub(super) async fn logged<F: std::future::Future<Output = ()>>(run: F) -> String {
    let (kept, guard) = crate::capture::logging(tracing::Level::DEBUG);
    run.await;
    drop(guard);
    kept.text()
}

/// The lines of `logs` that say `message`.
pub(super) fn lines<'l>(logs: &'l str, message: &str) -> Vec<&'l str> {
    logs.lines().filter(|line| line.contains(message)).collect()
}

/// The line `sent a zone transfer` names the kind of an IXFR answer and the serial of the client:
/// the count of the differences of an incremental one, and the reason of a whole one. An AXFR
/// names neither. Breaks: drop `from`, `differences` or `reason`, or give one to another kind.
#[tokio::test]
async fn the_line_of_a_transfer_names_its_kind_and_the_serial_of_the_client() {
    let service = gated(&listed(&versions()), crate::Ixfr::Incremental);
    let logs = logged(async {
        transfer(ask_from(&service, CLIENT, 2).await).end(Ended::Sent);
        transfer(ask_from(&service, CLIENT, 1).await).end(Ended::Sent);
        transfer(ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await).end(Ended::Sent);
    })
    .await;
    let sent = lines(&logs, "sent a zone transfer");
    assert_eq!(sent.len(), 3, "{logs}");
    assert!(sent[0].contains("kind=\"ixfr-incremental\""), "{logs}");
    assert!(sent[0].contains("from=2 differences=2 "), "{logs}");
    assert!(!sent[0].contains("reason="), "{logs}");
    assert!(
        sent[1].contains("kind=\"ixfr-whole\" from=1 reason=\"not-held\""),
        "{logs}"
    );
    assert!(!sent[1].contains("differences="), "{logs}");
    assert!(sent[2].contains("kind=\"axfr\""), "{logs}");
    for field in ["from=", "differences=", "reason="] {
        assert!(!sent[2].contains(field), "{field}: {logs}");
    }
}

/// An incremental IXFR over TLS from a client that showed a pinned key names the transport and the
/// key in its line, as a whole transfer does. Break: the constructor of an incremental transfer
/// takes no channel.
#[tokio::test]
async fn an_incremental_ixfr_over_tls_names_its_transport_and_key() {
    let pin = dns_proto::KeyPin::new([9; dns_proto::KeyPin::LEN]);
    let service = gated(&listed(&versions()), crate::Ixfr::Incremental);
    let rule = zone::TransferRule::with_client_keys(nets(&[CLIENT]), Vec::new(), vec![pin])
        .expect("a rule");
    let settings = crate::Settings {
        zone_transfer: zone::TransferRules::new(vec![rule]).expect("rules"),
        ..service.settings()
    };
    let service = service.built_with(settings);
    let ctx = context(CLIENT, Transport::Tls).with_session(Arc::new(crate::Session {
        version: crate::TlsVersion::Tls13,
        alpn: Some(crate::Alpn::Dot),
        client_key: Some(pin),
    }));
    let logs = logged(async {
        let streamed = transfer(ask(&service, &ixfr(2), ctx).await);
        assert_eq!(streamed.kind(), TransferKind::IxfrIncremental);
        streamed.end(Ended::Sent);
    })
    .await;
    let sent = lines(&logs, "sent a zone transfer");
    assert_eq!(sent.len(), 1, "{logs}");
    assert!(sent[0].contains("kind=\"ixfr-incremental\""), "{logs}");
    assert!(sent[0].contains("transport=\"tls\""), "{logs}");
    assert!(sent[0].contains(&format!("client_key={pin} ")), "{logs}");
}

/// An answer of one SOA writes the debug line `answered an IXFR with the SOA`, with the zone, the
/// client, the serial of the client, that of the zone, the transport and the kind: over TCP at the
/// serial, over UDP at the serial and behind it. The answer over UDP inside the whole-zone time
/// holds no SOA, and writes no such line. The control: a transfer writes none. Breaks: drop a
/// field, or write the line for the TC answer.
#[tokio::test]
async fn an_answer_of_one_soa_writes_its_debug_line() {
    let service = gated(&listed(&versions()), crate::Ixfr::Incremental);
    let waiting = gated(
        &listed_from(Fresh::WholeZoneTime, &versions()[1..2]),
        crate::Ixfr::Incremental,
    );
    let logs = logged(async {
        assert_eq!(
            single(&ask_from(&service, CLIENT, 4).await).0.answers.len(),
            1
        );
        assert_eq!(udp_from(&service, CLIENT, 4).await.answers.len(), 1);
        assert_eq!(udp_from(&service, CLIENT, 2).await.answers.len(), 1);
        drop(transfer(ask_from(&service, CLIENT, 2).await));
    })
    .await;
    let soa = lines(&logs, "answered an IXFR with the SOA");
    assert_eq!(soa.len(), 3, "{logs}");
    for (line, (from, transport, kind)) in soa.iter().zip([
        (4, "tcp", "ixfr-current"),
        (4, "udp", "ixfr-current"),
        (2, "udp", "ixfr-over-tcp"),
    ]) {
        let fields = format!(
            "zone=example-test client={CLIENT} from={from} serial=4 \
             transport=\"{transport}\" kind=\"{kind}\""
        );
        assert!(line.contains(&fields), "{fields}: {logs}");
    }
    let logs = logged(async {
        let tc = udp_from(&waiting, CLIENT, 3).await;
        assert!(tc.flags.truncated() && tc.answers.is_empty());
    })
    .await;
    assert_eq!(
        lines(&logs, "answered an IXFR with the SOA"),
        Vec::<&str>::new(),
        "{logs}"
    );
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
    service.reload(tadoru_core::Revision::new(7), settings);
    assert_eq!(gauges(), expected(&listed));
    let settings = crate::Settings {
        zones: Arc::clone(&bare),
        ..service.settings()
    };
    service.reload(tadoru_core::Revision::new(8), settings);
    assert_eq!(gauges(), expected(&bare));
}
