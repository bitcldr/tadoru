//! The incremental answers of `docs/12-zone-replication/03-ixfr.md`. Each run of differences reads
//! back through `Reader` and applies through `zone::testing::apply_strict`, which takes a deletion
//! of a record only where the copy holds it in that exact form. Every zone is padded: a zone of
//! three records holds no difference, and its tests would pass for the wrong reason.

use super::*;
use crate::transfer::{TransferKind, Transfers, WholeReason, run_footprint};
use zone::testing::{Secondary, apply_strict};
use zone::{Fresh, Publish, Published};

/// The client of every test, which the rules of [`kept`] allow.
const CLIENT: &str = "192.0.2.1";

/// `example.test.` at `serial`: its SOA, its NS and `ns`, and the hosts `h00` to `h23` at
/// `192.0.2.100` to `192.0.2.123`, each of `moved` at its own last octet in place, and each of
/// `added` as a new host.
fn padded(serial: u32, moved: &[(u8, u8)], added: &[&str]) -> zone::Zone {
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns.example.test. admin.example.test. ( {serial} 3600 600 604800 300 )\n\
         @ IN NS ns.example.test.\nns IN A 192.0.2.53\n"
    );
    for host in 0..24u8 {
        let last = moved
            .iter()
            .find(|(moved, _)| *moved == host)
            .map_or(100 + host, |(_, last)| *last);
        text.push_str(&format!("h{host:02} IN A 192.0.2.{last}\n"));
    }
    for name in added {
        text.push_str(&format!("{name} IN A 192.0.2.250\n"));
    }
    zone_of("example.test.", &text, None, None)
}

/// The versions of the tests: 2, then 3 with `h03` moved, then 4 with `h07` moved and `new` added.
fn versions() -> [zone::Zone; 3] {
    [
        padded(2, &[], &[]),
        padded(3, &[(3, 203)], &[]),
        padded(4, &[(3, 203), (7, 207)], &["new"]),
    ]
}

/// The set that serves the last of `versions`, with the list that publishing each of them in turn
/// gives: the first one fresh for `fresh`, each next one a generation over every owner.
fn listed_from(fresh: Fresh, versions: &[zone::Zone]) -> Arc<zone::Zones> {
    let id = versions[0].id().clone();
    let mut before = zone::Zones::new(Vec::new(), zone::Served::Upstream).expect("no zone");
    for (at, version) in versions.iter().enumerate() {
        let after = if at == 0 {
            zone::Zones::new(vec![version.clone()], zone::Served::Upstream).expect("one zone")
        } else {
            before.with_zone(version.clone()).expect("the same apex")
        };
        let how = match at {
            0 => Publish::Fresh(fresh),
            _ => Publish::Generation,
        };
        let published = [Published { id: &id, how }];
        before = after
            .with_published(&before, &published)
            .expect("a publish of the zone of the set")
            .zones;
    }
    Arc::new(before)
}

/// [`listed_from`] after a start.
fn listed(versions: &[zone::Zone]) -> Arc<zone::Zones> {
    listed_from(Fresh::Start, versions)
}

/// The operator's zone of `set`, behind its `Arc`.
fn served(set: &zone::Zones) -> &Arc<zone::Zone> {
    set.at_apex(&Name::from_text("example.test.").expect("a name"))
        .expect("the zone")
}

/// The run of `set` from `serial`, with the SOA record that ends it.
fn run_of(
    set: &zone::Zones,
    serial: u32,
) -> (Record<'static>, Vec<Arc<dns_proto::transfer::Difference>>) {
    let list = set.differences(served(set)).expect("a list");
    let run = list
        .since(serial)
        .expect("a difference from the serial")
        .to_vec();
    (list.soa().clone(), run)
}

/// The counts of a transfer for [`CLIENT`], which has started one.
fn counts(limits: super::super::TransferLimits) -> Arc<Transfers> {
    let counts = Arc::new(Transfers::new(limits));
    counts.start(CLIENT.parse().expect("an address"), Instant::now());
    counts
}

/// The incremental transfer of the run of `set` from `serial`, admitted by `counts`.
fn incremental(set: &zone::Zones, serial: u32, counts: &Arc<Transfers>) -> Transfer {
    let (soa, run) = run_of(set, serial);
    let footprint = run_footprint(&soa, &run);
    let place = counts
        .place(CLIENT.parse().expect("an address"), Instant::now())
        .expect("a place");
    let held = place.with_run(footprint).expect("room for the run");
    let ctx = context(CLIENT, Transport::Tcp);
    Transfer::incremental(served(set), (soa, run), &ixfr(serial), &ctx, held)
}

/// The stream of `transfer`, an answer to an IXFR from `serial`, reads back whole, to the
/// records of `zone`.
fn reads_whole_from(transfer: &Transfer, serial: u32, zone: &zone::Zone) {
    let mode = Mode::Ixfr {
        serial,
        datagram: false,
    };
    let Transferred::Whole { soa, records } = read_back(transfer, mode) else {
        panic!("not a whole zone");
    };
    let mut got = records;
    got.push(soa);
    let order: Vec<&Record<'static>> = zone.transfer_order().collect();
    assert_eq!(
        sorted(&got),
        sorted(order[..order.len() - 1].iter().copied())
    );
}

/// The differences of a stream that reads back as incremental from `serial`, applied strictly to
/// the copy of `from`.
fn applied(transfer: &Transfer, serial: u32, from: &zone::Zone) -> Secondary {
    let Transferred::Incremental { differences, .. } = read_back(
        transfer,
        Mode::Ixfr {
            serial,
            datagram: false,
        },
    ) else {
        panic!("not an incremental answer");
    };
    apply_strict(&Secondary::of(from), differences.iter()).expect("a strict apply")
}

/// An incremental transfer sends the SOA of the zone, the records of each difference of its run,
/// and the SOA again, so the reader reads it as incremental, and the strict apply of its
/// differences to the copy at the serial of the client gives the zone that serves. The control:
/// the same set as a whole transfer reads back whole. Break: a body without its closing SOA gives
/// a stream that the reader ends early.
#[test]
fn an_incremental_transfer_sends_the_soa_its_differences_and_the_soa() {
    let versions = versions();
    let set = listed(&versions);
    let counts = counts(roomy());
    for (serial, from) in [(2, &versions[0]), (3, &versions[1])] {
        let transfer = incremental(&set, serial, &counts);
        assert_eq!(transfer.kind(), TransferKind::IxfrIncremental);
        assert_eq!(
            applied(&transfer, serial, from),
            Secondary::of(&versions[2])
        );
    }
    let held = counts
        .admit(
            CLIENT.parse().expect("an address"),
            served(&set),
            Instant::now(),
        )
        .expect("room");
    let ctx = context(CLIENT, Transport::Tcp);
    let whole = Transfer::whole(
        served(&set),
        &ixfr(2),
        &ctx,
        (TransferKind::IxfrWhole, None),
        held,
    );
    reads_whole_from(&whole, 2, &versions[2]);
}

/// An incremental transfer holds no version of its zone: the counts hold no version, its run is
/// in the budget while it runs, and both go back when it drops. The control: a whole transfer of
/// the same zone holds one version. Break: a run held as `Retained::Version` counts a version.
#[test]
fn an_incremental_transfer_holds_no_version_of_its_zone() {
    let set = listed(&versions());
    let counts = counts(roomy());
    let zone = Arc::clone(served(&set));
    let before = Arc::strong_count(&zone);
    let transfer = incremental(&set, 2, &counts);
    let (soa, run) = run_of(&set, 2);
    assert_eq!(counts.holding(), (0, 1));
    assert_eq!(
        counts.reserved(),
        (run_footprint(&soa, &run), run_footprint(&soa, &run))
    );
    assert_eq!(Arc::strong_count(&zone), before);
    drop(transfer);
    assert_eq!(counts.holding(), (0, 0));
    assert_eq!(counts.reserved(), (0, 0));
    let held = counts
        .admit(CLIENT.parse().expect("an address"), &zone, Instant::now())
        .expect("room");
    assert_eq!(counts.holding(), (1, 1));
    drop(held);
}

/// The gate of incremental answers is shut by default: a set that holds a list still gets the
/// whole zone for a client behind it, as `02-axfr.md` answers. The control: the set holds the run
/// that a client at 2 would get. Break: `Incremental` as the default sends the run.
#[tokio::test]
async fn the_gate_is_whole_by_default() {
    assert_eq!(crate::Settings::default().ixfr, crate::Ixfr::Whole);
    let set = listed(&versions());
    assert_eq!(run_of(&set, 2).1.len(), 2);
    let service = DnsService::new()
        .with_transfer_limits(roomy())
        .with_zones(Arc::clone(&set));
    let settings = crate::Settings {
        zone_transfer: rules(&[&[CLIENT]]),
        ..service.settings()
    };
    let service = service.built_with(settings);
    let whole = transfer(ask(&service, &ixfr(2), context(CLIENT, Transport::Tcp)).await);
    assert_eq!(whole.kind(), TransferKind::IxfrWhole);
    reads_whole_from(&whole, 2, served(&set));
}

/// A service over `set` with the rules of [`CLIENT`] and the gate `ixfr`.
fn gated(set: &Arc<zone::Zones>, ixfr: crate::Ixfr) -> DnsService {
    let service = DnsService::new()
        .with_transfer_limits(roomy())
        .with_zones(Arc::clone(set));
    let settings = crate::Settings {
        zone_transfer: rules(&[&[CLIENT]]),
        ixfr,
        ..service.settings()
    };
    service.built_with(settings)
}

/// What `service` answers an IXFR from `serial` of `client` over TCP.
async fn ask_from(service: &DnsService, client: &str, serial: u32) -> (Streamed, Vec<u8>) {
    ask(service, &ixfr(serial), context(client, Transport::Tcp)).await
}

/// How many times this thread read a list, by `Zones::differences`.
fn reads() -> usize {
    zone::testing::DIFFERENCES_READ.with(std::cell::Cell::get)
}

/// Under the gate `Incremental`, a client that no rule allows gets its refusal, REFUSED with code
/// 18 and no record, and no list is read for it. The control: the client that the rules allow
/// gets the run, and its decision reads the list. Break: a list read before the check of the
/// client moves the count for the stranger.
#[tokio::test]
async fn a_stranger_gets_its_refusal_and_no_record_under_the_gate() {
    let service = gated(&listed(&versions()), crate::Ixfr::Incremental);
    let before = reads();
    let refused = ask_from(&service, "198.51.100.7", 2).await;
    assert_eq!(coded(&refused), prohibited());
    assert!(single(&refused).0.answers.is_empty());
    assert_eq!(reads(), before);
    let allowed = transfer(ask_from(&service, CLIENT, 2).await);
    assert_eq!(allowed.kind(), TransferKind::IxfrIncremental);
    assert_eq!(reads(), before + 1);
}

/// A client at each start of the list gets the differences from it, which apply strictly to its
/// copy and give the zone that serves. The control: a client at the serial of the zone gets one
/// SOA. Break: the whole list in place of `since(C)` sends the client at 3 the difference from 2
/// too, which the strict apply refuses.
#[tokio::test]
async fn a_client_at_a_start_of_the_list_gets_the_differences_from_it() {
    let versions = versions();
    let service = gated(&listed(&versions), crate::Ixfr::Incremental);
    for (serial, from) in [(2, &versions[0]), (3, &versions[1])] {
        let run = transfer(ask_from(&service, CLIENT, serial).await);
        assert_eq!(run.kind(), TransferKind::IxfrIncremental, "{serial}");
        assert_eq!(run.reason(), None);
        assert_eq!(applied(&run, serial, from), Secondary::of(&versions[2]));
    }
    let current = ask_from(&service, CLIENT, 4).await;
    assert_eq!(single(&current).0.answers.len(), 1);
}

/// A client at a serial that the list does not start at gets the whole zone: before the list
/// (`not-held`), at a serial behind the zone that it never served (`not-held`), and exactly 2^31
/// away (`undefined`). Each stream reads back whole. The control: a client at the first serial of
/// the same list gets the run. Break: `since` by the nearest older serial sends the client at 2 a
/// run from 3.
#[tokio::test]
async fn a_client_where_no_difference_starts_gets_the_whole_zone_with_its_reason() {
    let versions = versions();
    // A start at 3 emptied the list there, so it holds the difference from 3 alone.
    let service = gated(&listed(&versions[1..]), crate::Ixfr::Incremental);
    let half = 4u32.wrapping_add(1 << 31);
    for (serial, reason) in [
        (2, WholeReason::NotHeld),
        (1, WholeReason::NotHeld),
        (half, WholeReason::Undefined),
    ] {
        let whole = transfer(ask_from(&service, CLIENT, serial).await);
        assert_eq!(
            (whole.kind(), whole.reason()),
            (TransferKind::IxfrWhole, Some(reason)),
            "{serial}"
        );
        reads_whole_from(&whole, serial, &versions[2]);
    }
    let run = transfer(ask_from(&service, CLIENT, 3).await);
    assert_eq!(applied(&run, 3, &versions[1]), Secondary::of(&versions[2]));
}

/// A zone whose list holds no difference, after a start, and a zone with no list at all, each give
/// the whole zone with the reason `empty`. The control: one change later, the client at the old
/// head gets one difference. Break: no list read as `not-held` gives another reason.
#[tokio::test]
async fn an_empty_list_or_none_gets_the_whole_zone_empty() {
    let versions = versions();
    let none = Arc::new(
        zone::Zones::new(vec![versions[1].clone()], zone::Served::Upstream).expect("one zone"),
    );
    for set in [listed(&versions[1..2]), none] {
        let service = gated(&set, crate::Ixfr::Incremental);
        let whole = transfer(ask_from(&service, CLIENT, 2).await);
        assert_eq!(whole.reason(), Some(WholeReason::Empty));
        reads_whole_from(&whole, 2, &versions[1]);
    }
    let service = gated(&listed(&versions[1..]), crate::Ixfr::Incremental);
    let run = transfer(ask_from(&service, CLIENT, 3).await);
    assert_eq!(applied(&run, 3, &versions[1]), Secondary::of(&versions[2]));
}

/// A transfer keeps the run that its decision took: a publish of the zone at 5 after the decision
/// does not change what it sends, which ends at 4 and applies strictly to the zone at 4. The
/// control: a new query after the publish gets the run to 5. Break: a transfer that reads the
/// live set at each message ends at 5.
#[tokio::test]
async fn a_zone_that_changes_after_the_decision_sends_the_old_differences_whole() {
    let versions = versions();
    let service = gated(&listed(&versions), crate::Ixfr::Incremental);
    let run = transfer(ask_from(&service, CLIENT, 2).await);
    let mut five = versions.to_vec();
    five.push(padded(5, &[(3, 203), (7, 207), (9, 209)], &["new"]));
    service.reload_zones(listed(&five), None);
    assert_eq!(applied(&run, 2, &versions[0]), Secondary::of(&versions[2]));
    let after = transfer(ask_from(&service, CLIENT, 2).await);
    assert_eq!(applied(&after, 2, &versions[0]), Secondary::of(&five[3]));
}

/// Under the gate `Whole`, the answers of `02-axfr.md`: the whole zone with no reason, and no list
/// read, for a client at each start of the list. The control: the same set under the gate
/// `Incremental` sends the run. Break: the list read under `Whole` moves the count.
#[tokio::test]
async fn under_the_gate_whole_no_list_is_read() {
    let set = listed(&versions());
    let service = gated(&set, crate::Ixfr::Whole);
    let before = reads();
    for serial in [2, 3] {
        let whole = transfer(ask_from(&service, CLIENT, serial).await);
        assert_eq!(
            (whole.kind(), whole.reason()),
            (TransferKind::IxfrWhole, None)
        );
    }
    assert_eq!(reads(), before);
    let open = gated(&set, crate::Ixfr::Incremental);
    let run = transfer(ask_from(&open, CLIENT, 2).await);
    assert_eq!(run.kind(), TransferKind::IxfrIncremental);
}

/// How many times this thread priced a run of differences.
fn priced() -> usize {
    crate::transfer::FOOTPRINTS.with(std::cell::Cell::get)
}

/// A client that finds every place of its address taken gets the SERVFAIL of a limit, and its
/// IXFR from behind costs no read of the list and no walk of a run: the place comes first
/// (R-IX12-001 of the review). The control: once one of its transfers ends, the same IXFR reads
/// the list once, prices its run once, and gets it. Break: the place taken after the list is read
/// moves both counts for the refused client.
#[tokio::test]
async fn a_client_with_no_place_left_costs_no_read_of_the_list() {
    let versions = versions();
    let service = gated(&listed(&versions), crate::Ixfr::Incremental);
    let first = transfer(ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await);
    let second = transfer(ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await);
    let (read, walked) = (reads(), priced());
    let refused = ask_from(&service, CLIENT, 2).await;
    assert_eq!(coded(&refused), (Rcode::SERVFAIL, Vec::new()));
    assert_eq!((reads(), priced()), (read, walked));
    drop(first);
    let run = transfer(ask_from(&service, CLIENT, 2).await);
    assert_eq!((reads(), priced()), (read + 1, walked + 1));
    assert_eq!(applied(&run, 2, &versions[0]), Secondary::of(&versions[2]));
    drop((second, run));
}
